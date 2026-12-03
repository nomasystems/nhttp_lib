-module(nhttp_multipart).

-moduledoc """
The `multipart/*` media types (RFC 2046 Section 5.1), for every subtype.

`boundary/1` reads the `boundary` parameter of a parsed media type. The
parameter is required. Its value is 1 to 70 `bchars`, and the last octet is
not a space (RFC 2046 Section 5.1.1):

```
bchars := DIGIT / ALPHA / "'" / "(" / ")" / "+" / "_" / "," / "-" /
          "." / "/" / ":" / "=" / "?" / " "
```

A media type with two `boundary` parameters is `invalid_boundary`, because
two recipients can select different values.

## Decoder

`decoder/2`, `decode/2` and `finish/1` read a body incrementally. Each call
to `decode/2` takes the next octets of the body and returns the events that
they complete:

```erlang
{ok, Boundary} = nhttp_multipart:boundary(MediaType),
{ok, D0} = nhttp_multipart:decoder(Boundary, #{max_header_size => 8192}),
{ok, Events, D1} = nhttp_multipart:decode(Chunk, D0),
ok = nhttp_multipart:finish(D1).
```

A part gives `{headers, Headers}`, zero or more `{body, Octets}` and
`end_of_part`. The close-delimiter gives `done`. A `{body, _}` event is never
empty, and an input that holds no delimiter gives two `{body, _}` events at
most.

The decoder reads the grammar of RFC 2046 Section 5.1.1:

```
multipart-body := [preamble CRLF] dash-boundary transport-padding CRLF
                  body-part *encapsulation close-delimiter
                  transport-padding [CRLF epilogue]
encapsulation  := delimiter transport-padding CRLF body-part
delimiter      := CRLF dash-boundary
dash-boundary  := "--" boundary
close-delimiter := delimiter "--"
body-part      := MIME-part-headers [CRLF *OCTET]
```

- The decoder skips the preamble. It accepts `--B` at offset 0, or after a
  CRLF. A `--B` in the middle of a line is preamble or body data.
- After a delimiter, the decoder skips SP and HTAB, then requires CRLF, or
  `--` for the close-delimiter. Other octets are `invalid_delimiter`, because
  the delimiter must not be the prefix of a line (RFC 2046 Section 5.1).
- A part can have no headers, and it can have no body. `--B` directly after
  the empty line ends a part with no body.
- After `done`, the decoder discards all input, which is the epilogue.
- Line ends are CRLF. A bare LF where the grammar wants CRLF is `bare_lf`.
  A bare LF in a body is data.
- Part header names are lowercase. A field without a colon, a name that is
  not a token, an obs-fold line, or a value with a control octet other than
  HTAB is `invalid_header`. Values keep octets 0x80 to 0xFF.
- `finish/1` returns `ok` only after `done`. A body that ends anywhere else
  is `truncated`.

The limits of `t:limits/0` default to `infinity`. `max_header_size` counts
the transport padding before a header block and each field line with its
CRLF. It also bounds the octets that the decoder keeps for a header block
that is not complete. `max_parts` counts the parts that start.

A `{body, _}` event or a header value above 64 octets is a sub-binary of
the input, so it keeps the input binary alive. A caller that stores one
calls `binary:copy/1` first. The runtime copies a slice of 64 octets or
less into a heap binary. The decoder keeps at most `byte_size(Boundary) + 3`
octets of a body between two calls.

A decoder holds compiled patterns from `binary:compile_pattern/1`, so it is
valid only on the node that made it.
""".

-export([boundary/1]).

-export([decoder/2, decode/2, finish/1]).

-export_type([boundary_error/0]).

-export_type([decode_error/0, decoder/0, event/0, limit/0, limits/0]).

-type boundary_error() :: not_multipart | missing_boundary | invalid_boundary.

-type limit() :: pos_integer() | infinity.

-type limits() :: #{
    max_header_size => limit(),
    max_headers_count => limit(),
    max_parts => limit()
}.

-type event() ::
    {headers, nhttp_lib:headers()}
    | {body, binary()}
    | end_of_part
    | done.

-type decode_error() ::
    invalid_delimiter
    | bare_lf
    | invalid_header
    | header_too_large
    | too_many_headers
    | too_many_parts
    | truncated.

-type phase() :: preamble | body | delimiter | headers | done.

-define(MAX_BOUNDARY_SIZE, 70).

-define(CRLF, <<"\r\n">>).

-define(IS_BCHAR(C),
    ((C >= $0 andalso C =< $9) orelse
        (C >= $a andalso C =< $z) orelse
        (C >= $A andalso C =< $Z) orelse
        C =:= $' orelse C =:= $( orelse C =:= $) orelse C =:= $+ orelse
        C =:= $_ orelse C =:= $, orelse C =:= $- orelse C =:= $. orelse
        C =:= $/ orelse C =:= $: orelse C =:= $= orelse C =:= $? orelse
        C =:= $\s)
).

-record(mp_dec, {
    delimiter :: binary(),
    delimiter_cp :: binary:cp(),
    lf_cp :: binary:cp(),
    max_header_size :: limit(),
    max_headers_count :: limit(),
    max_parts :: limit(),
    phase = preamble :: phase(),
    tail = ?CRLF :: binary(),
    virtual = byte_size(?CRLF) :: non_neg_integer(),
    padding = 0 :: non_neg_integer(),
    pending = none :: none | dash | cr,
    block = <<>> :: binary(),
    line = 0 :: non_neg_integer(),
    last_cr = false :: boolean(),
    parts = 0 :: non_neg_integer()
}).

-opaque decoder() :: #mp_dec{}.

-doc """
Read the boundary of a `multipart/*` media type.

Give the result of `nhttp_media_type:parse/1` or
`nhttp_media_type:content_type/1`. The boundary keeps its case.
""".
-spec boundary(nhttp_media_type:media_type()) -> {ok, binary()} | {error, boundary_error()}.
boundary(#{type := <<"multipart">>, params := Params}) ->
    case [Value || {<<"boundary">>, Value} <- Params] of
        [] -> {error, missing_boundary};
        [Value] -> valid_boundary(Value);
        [_, _ | _] -> {error, invalid_boundary}
    end;
boundary(#{type := _}) ->
    {error, not_multipart}.

-doc """
Make a decoder for the body of a `multipart/*` message with `Boundary`.

The boundary is checked again with the rule of `boundary/1`.
""".
-spec decoder(binary(), limits()) -> {ok, decoder()} | {error, invalid_boundary}.
decoder(Boundary, Limits) ->
    case valid_boundary(Boundary) of
        {ok, Boundary} ->
            Delimiter = <<"\r\n--", Boundary/binary>>,
            {ok, #mp_dec{
                delimiter = Delimiter,
                delimiter_cp = binary:compile_pattern(Delimiter),
                lf_cp = binary:compile_pattern(<<"\n">>),
                max_header_size = maps:get(max_header_size, Limits, infinity),
                max_headers_count = maps:get(max_headers_count, Limits, infinity),
                max_parts = maps:get(max_parts, Limits, infinity)
            }};
        {error, invalid_boundary} = Error ->
            Error
    end.

-doc """
Decode the next octets of the body.

The events are in the order of the body. On an error, the decoder is not
usable any more.
""".
-spec decode(binary(), decoder()) -> {ok, [event()], decoder()} | {error, decode_error()}.
decode(Input, #mp_dec{} = Decoder) when is_binary(Input) ->
    case step(Input, Decoder, []) of
        {ok, Events, Decoder1} -> {ok, lists:reverse(Events), Decoder1};
        {error, _Reason} = Error -> Error
    end.

-doc "Check that the body ended with the close-delimiter.".
-spec finish(decoder()) -> ok | {error, truncated}.
finish(#mp_dec{phase = done}) ->
    ok;
finish(#mp_dec{}) ->
    {error, truncated}.

-spec step(binary(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
step(_Input, #mp_dec{phase = done} = D, Acc) ->
    {ok, Acc, D};
step(<<>>, D, Acc) ->
    {ok, Acc, D};
step(Input, #mp_dec{phase = preamble} = D, Acc) ->
    scan(Input, D, Acc);
step(Input, #mp_dec{phase = body} = D, Acc) ->
    scan(Input, D, Acc);
step(Input, #mp_dec{phase = delimiter} = D, Acc) ->
    after_delimiter(Input, D, Acc);
step(Input, #mp_dec{phase = headers} = D, Acc) ->
    header_lines(Input, 0, D#mp_dec.line, D, Acc).

-spec scan(binary(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
scan(Input, #mp_dec{tail = <<>>, delimiter_cp = Cp, delimiter = Delimiter} = D, Acc) ->
    case binary:match(Input, Cp) of
        {Pos, Len} ->
            Acc1 = end_of_part(D, data(D, binary:part(Input, 0, Pos), Acc)),
            step(split(Input, Pos + Len), D#mp_dec{phase = delimiter}, Acc1);
        nomatch ->
            Start = tail_start(Input, Delimiter),
            Tail = binary:copy(split(Input, Start)),
            {ok, data(D, binary:part(Input, 0, Start), Acc), D#mp_dec{tail = Tail, virtual = 0}}
    end;
scan(Input, #mp_dec{tail = Tail, virtual = Virtual, delimiter = Delimiter} = D, Acc) ->
    Need = byte_size(Delimiter) - byte_size(Tail),
    Rest = split(Delimiter, byte_size(Tail)),
    case binary:longest_common_prefix([Input, Rest]) of
        Need ->
            Acc1 = end_of_part(D, Acc),
            step(split(Input, Need), D#mp_dec{phase = delimiter, tail = <<>>, virtual = 0}, Acc1);
        Common when Common =:= byte_size(Input) ->
            {ok, Acc, D#mp_dec{tail = <<Tail/binary, Input/binary>>}};
        _Common ->
            Acc1 = data(D, split(Tail, Virtual), Acc),
            scan(Input, D#mp_dec{tail = <<>>, virtual = 0}, Acc1)
    end.

-spec data(decoder(), binary(), [event()]) -> [event()].
data(_D, <<>>, Acc) -> Acc;
data(#mp_dec{phase = preamble}, _Octets, Acc) -> Acc;
data(#mp_dec{phase = body}, Octets, Acc) -> [{body, Octets} | Acc].

-spec end_of_part(decoder(), [event()]) -> [event()].
end_of_part(#mp_dec{phase = preamble}, Acc) -> Acc;
end_of_part(#mp_dec{phase = body}, Acc) -> [end_of_part | Acc].

%% The delimiter holds one CR, at offset 0, because CR is not a `bchar`. The
%% longest suffix of the input that is a prefix of the delimiter therefore
%% starts at the last CR of the input, or it is empty.
-spec tail_start(binary(), binary()) -> non_neg_integer().
tail_start(Input, Delimiter) ->
    Size = byte_size(Input),
    case last_cr(Input, Size - 1, max(0, Size - byte_size(Delimiter) + 1)) of
        none ->
            Size;
        Pos ->
            case binary:longest_common_prefix([split(Input, Pos), Delimiter]) of
                Common when Common =:= Size - Pos -> Pos;
                _Common -> Size
            end
    end.

-spec last_cr(binary(), integer(), non_neg_integer()) -> non_neg_integer() | none.
last_cr(Input, Pos, Min) when Pos >= Min ->
    case binary:at(Input, Pos) of
        $\r -> Pos;
        _ -> last_cr(Input, Pos - 1, Min)
    end;
last_cr(_Input, _Pos, _Min) ->
    none.

-spec after_delimiter(binary(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
after_delimiter(<<>>, D, Acc) ->
    {ok, Acc, D};
after_delimiter(<<$-, _/binary>>, #mp_dec{pending = dash} = D, Acc) ->
    {ok, [done | Acc], D#mp_dec{phase = done, pending = none}};
after_delimiter(<<$\n, Rest/binary>>, #mp_dec{pending = cr} = D, Acc) ->
    start_part(Rest, D, Acc);
after_delimiter(<<_, _/binary>>, #mp_dec{pending = dash}, _Acc) ->
    {error, invalid_delimiter};
after_delimiter(<<_, _/binary>>, #mp_dec{pending = cr}, _Acc) ->
    {error, invalid_delimiter};
after_delimiter(<<$-, Rest/binary>>, #mp_dec{padding = 0} = D, Acc) ->
    after_delimiter(Rest, D#mp_dec{pending = dash}, Acc);
after_delimiter(<<$\r, Rest/binary>>, D, Acc) ->
    after_delimiter(Rest, D#mp_dec{pending = cr}, Acc);
after_delimiter(<<$\n, _/binary>>, _D, _Acc) ->
    {error, bare_lf};
after_delimiter(<<C, Rest/binary>>, #mp_dec{padding = Padding} = D, Acc) when
    C =:= $\s; C =:= $\t
->
    case exceeds(Padding + 1, D#mp_dec.max_header_size) of
        true -> {error, header_too_large};
        false -> after_delimiter(Rest, D#mp_dec{padding = Padding + 1}, Acc)
    end;
after_delimiter(<<_, _/binary>>, _D, _Acc) ->
    {error, invalid_delimiter}.

-spec start_part(binary(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
start_part(Input, #mp_dec{parts = Parts, max_parts = MaxParts} = D, Acc) ->
    case exceeds(Parts + 1, MaxParts) of
        true ->
            {error, too_many_parts};
        false ->
            Part = D#mp_dec{
                phase = headers,
                pending = none,
                parts = Parts + 1,
                block = <<>>,
                line = 0,
                last_cr = false
            },
            step(Input, Part, Acc)
    end.

%% `Off` is the start of the current line in `Input`, and `Line` is the number
%% of octets of that line before `Off`, in the buffered block.
-spec header_lines(binary(), non_neg_integer(), non_neg_integer(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
header_lines(Input, Off, Line, #mp_dec{lf_cp = Lf} = D, Acc) ->
    case binary:match(Input, Lf, [{scope, {Off, byte_size(Input) - Off}}]) of
        nomatch ->
            buffer_block(Input, Line + byte_size(Input) - Off, D, Acc);
        {Pos, 1} ->
            case after_cr(Input, Pos, D) of
                false -> {error, bare_lf};
                true when Line + Pos - Off =:= 1 -> end_block(Input, Pos + 1, D, Acc);
                true -> header_lines(Input, Pos + 1, 0, D, Acc)
            end
    end.

-spec after_cr(binary(), non_neg_integer(), decoder()) -> boolean().
after_cr(_Input, 0, #mp_dec{last_cr = LastCr}) ->
    LastCr;
after_cr(Input, Pos, _D) ->
    binary:at(Input, Pos - 1) =:= $\r.

-spec buffer_block(binary(), non_neg_integer(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
buffer_block(Input, Line, #mp_dec{block = Block, padding = Padding} = D, Acc) ->
    Size = byte_size(Block) + byte_size(Input),
    case exceeds(Padding + Size, plus_one(D#mp_dec.max_header_size)) of
        true ->
            {error, header_too_large};
        false ->
            Block1 =
                case Block of
                    <<>> -> binary:copy(Input);
                    _ -> <<Block/binary, Input/binary>>
                end,
            LastCr = binary:last(Input) =:= $\r,
            {ok, Acc, D#mp_dec{block = Block1, line = Line, last_cr = LastCr}}
    end.

-spec end_block(binary(), pos_integer(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
end_block(Input, End, #mp_dec{block = Buffered, padding = Padding} = D, Acc) ->
    Block =
        case Buffered of
            <<>> -> binary:part(Input, 0, End);
            _ -> <<Buffered/binary, (binary:part(Input, 0, End))/binary>>
        end,
    case
        nhttp_h1:parse_field_block(
            Block, Padding, D#mp_dec.max_header_size, D#mp_dec.max_headers_count
        )
    of
        {ok, Headers} ->
            Body = D#mp_dec{
                phase = body,
                tail = ?CRLF,
                virtual = byte_size(?CRLF),
                padding = 0,
                block = <<>>,
                line = 0
            },
            step(split(Input, End), Body, [{headers, Headers} | Acc]);
        {error, bad_header} ->
            {error, invalid_header};
        {error, header_too_large} = Error ->
            Error;
        {error, too_many_headers} = Error ->
            Error
    end.

-spec exceeds(non_neg_integer(), limit()) -> boolean().
exceeds(_Value, infinity) -> false;
exceeds(Value, Max) -> Value > Max.

-spec plus_one(limit()) -> limit().
plus_one(infinity) -> infinity;
plus_one(Max) -> Max + 1.

-spec split(binary(), non_neg_integer()) -> binary().
split(Bin, Pos) ->
    binary:part(Bin, Pos, byte_size(Bin) - Pos).

-spec valid_boundary(binary()) -> {ok, binary()} | {error, invalid_boundary}.
valid_boundary(Value) when
    byte_size(Value) >= 1,
    byte_size(Value) =< ?MAX_BOUNDARY_SIZE,
    binary_part(Value, byte_size(Value) - 1, 1) =/= <<$\s>>
->
    bchars(Value, Value);
valid_boundary(_Value) ->
    {error, invalid_boundary}.

-spec bchars(binary(), binary()) -> {ok, binary()} | {error, invalid_boundary}.
bchars(<<C, Rest/binary>>, Value) when ?IS_BCHAR(C) ->
    bchars(Rest, Value);
bchars(<<>>, Value) ->
    {ok, Value};
bchars(_Rest, _Value) ->
    {error, invalid_boundary}.
