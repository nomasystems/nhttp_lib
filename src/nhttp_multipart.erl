-module(nhttp_multipart).

-moduledoc """
The `multipart/*` media types (RFC 2046 Section 5.1), for every subtype.

`boundary/1` reads the `boundary` parameter from a `Content-Type` field
value. The parameter is required. Its value is 1 to 70 `bchars`, and the
last octet is not a space (RFC 2046 Section 5.1.1):

```
bchars := DIGIT / ALPHA / "'" / "(" / ")" / "+" / "_" / "," / "-" /
          "." / "/" / ":" / "=" / "?" / " "
```

A media type with two `boundary` parameters is `invalid_boundary`, because
two recipients can select different values. A boundary in a quoted-string
that holds a quoted-pair is `invalid_boundary` too. No `bchar` needs a
quoted-pair, so no conforming sender writes one, and Go `mime/multipart`
keeps the backslash where RFC 9110 Section 5.6.4 removes it.

## Decoder

`decoder/2`, `decode/2` and `finish/1` read a body incrementally. Each call
to `decode/2` takes the next octets of the body and returns the events that
they complete:

```erlang
{ok, Boundary} = nhttp_multipart:boundary(ContentType),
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
- `--` directly after a delimiter makes it the close-delimiter. Otherwise the
  decoder skips SP and HTAB, then requires CRLF. Other octets are
  `invalid_delimiter`, because the delimiter must not be the prefix of a
  line (RFC 2046 Section 5.1). Padding before `--` is `invalid_delimiter`.
- After the close-delimiter, the decoder skips SP and HTAB, then requires
  CRLF or the end of the body. Other octets are `invalid_delimiter`, and a
  bare LF is `bare_lf`.
- A part can have no headers, and it can have no body. `--B` directly after
  the empty line ends a part with no body.
- After the CRLF of the close line, the decoder discards all input, which is
  the epilogue.
- Line ends are CRLF. A bare LF where the grammar wants CRLF is `bare_lf`.
  `LF--B` without a CR before it is `bare_lf` in the preamble and in a body.
  A parser that also splits on `LF--B` finds a part there that a parser of
  CRLF only reads as data, so the decoder refuses both readings. Any other
  bare LF in a body is data.
- Part header names are lowercase. A field without a colon, a name that is
  not a token, an obs-fold line, or a value with a control octet other than
  HTAB is `invalid_header`. Values keep octets 0x80 to 0xFF.
- The decoder gives no part a default `Content-Type`. RFC 2046 Section 5.1
  makes it `text/plain`, and Section 5.1.5 makes it `message/rfc822` in
  `multipart/digest`. `nhttp_form_data:part/1` applies the default of RFC
  7578.

`done` is the event of the `--`, so a caller sees the end of the last part
at once. The close line can still fail after it. A body is valid only when
`finish/1` returns `ok`. `finish/1` returns `ok` after the close-delimiter
and its padding, and after its CRLF. A CR of the close line without its LF
at the end of the body is `truncated`, and so is a body that ends anywhere
else.

The limits of `t:limits/0` default to `infinity`. `decoder/2` refuses a key
outside `t:limits/0` and a value that is not `t:limit/0` with
`{invalid_limit, Key}`. `max_header_size` counts the transport padding after
a delimiter or a close-delimiter, and each field line with its CRLF. It also
bounds the octets that the decoder keeps for a header block that is not
complete. With `infinity`, the decoder keeps a header line without an LF
whole. `max_parts` counts the parts that start. No limit applies to the
preamble and the epilogue. The decoder keeps none of their octets, and the
body size limit of the caller is their only bound.

A `{body, _}` event or a header value above 64 octets is a sub-binary of
the input, so it keeps the input binary alive. A caller that stores one
calls `binary:copy/1` first. The runtime copies a slice of 64 octets or
less into a heap binary. The decoder keeps at most `byte_size(Boundary) + 3`
octets of a body between two calls.

A decoder holds compiled patterns from `binary:compile_pattern/1`, so it is
valid only on the node that made it.

## Encoder

`encode/2` writes a whole body. `part_head/3` and `close/1` write the octets
around each body, for a caller that sends the bodies itself:

```erlang
Boundary = nhttp_multipart:new_boundary(),
{ok, ContentType} = nhttp_multipart:content_type(<<"form-data">>, Boundary),
{ok, Size} = nhttp_multipart:encoded_size(Boundary, [{Headers, FileSize}]),
{ok, Head} = nhttp_multipart:part_head(Boundary, first, Headers),
{ok, Tail} = nhttp_multipart:close(Boundary).
```

The caller sends `Head`, the `FileSize` octets of the file, then `Tail`.

The first part starts with `--B`, every later part with `CRLF--B`, and the
body ends with `CRLF--B--CRLF` (RFC 2046 Section 5.1.1). A part header name
is a lowercase token (RFC 9110 Section 5.6.2). A value holds no control
octet other than HTAB, no `0x7F`, and no SP or HTAB at its edges (RFC 9110
Section 5.5). The encoder refuses any other field with
`{invalid_field, Reason, Name}`. Every function of the encoder checks the
boundary with the rule of `boundary/1` and refuses it with
`invalid_boundary`, and `content_type/2` refuses a subtype that is not a
token with `invalid_subtype`. No field and no boundary can thus end its
line or its block early.

The encoder does not read the bodies. A body that holds the delimiter ends
its part early, so the boundary must not occur in any body. `new_boundary/0`
gives 192 random bits, which makes that a matter of chance that a caller
can ignore.
""".

%%%-----------------------------------------------------------------------------
%% API - BOUNDARY
%%%-----------------------------------------------------------------------------
-export([boundary/1]).

%%%-----------------------------------------------------------------------------
%% API - DECODING
%%%-----------------------------------------------------------------------------
-export([decode/2, decoder/2, finish/1]).

%%%-----------------------------------------------------------------------------
%% API - ENCODING
%%%-----------------------------------------------------------------------------
-export([close/1, content_type/2, encode/2, encoded_size/2, new_boundary/0, part_head/3]).

%%%-----------------------------------------------------------------------------
%% TYPE EXPORTS
%%%-----------------------------------------------------------------------------
-export_type([boundary_error/0]).

-export_type([decode_error/0, decoder/0, decoder_error/0, event/0, limit/0, limits/0]).

-export_type([encode_error/0, field_error/0, part_headers/0, position/0]).

%%%-----------------------------------------------------------------------------
%% TYPES
%%%-----------------------------------------------------------------------------
-type boundary_error() :: invalid_media_type | not_multipart | missing_boundary | invalid_boundary.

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

-type decoder_error() :: invalid_boundary | {invalid_limit, term()}.

-type decode_error() ::
    invalid_delimiter
    | bare_lf
    | invalid_header
    | header_too_large
    | too_many_headers
    | too_many_parts
    | truncated.

-type part_headers() :: nhttp_lib:headers().

-type position() :: first | next.

-type field_error() ::
    {invalid_field, nhttp_headers:field_name_error() | nhttp_headers:field_value_error(), binary()}.

-type encode_error() :: invalid_boundary | no_parts | field_error().

-type phase() :: preamble | body | delimiter | headers | close | done.

%%%-----------------------------------------------------------------------------
%% MACROS
%%%-----------------------------------------------------------------------------
-define(MAX_BOUNDARY_SIZE, 70).

-define(BOUNDARY_RANDOM_OCTETS, 24).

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

%%%-----------------------------------------------------------------------------
%% RECORDS
%%%-----------------------------------------------------------------------------
-record(mp_dec, {
    delimiter :: binary(),
    lf_delimiter :: binary(),
    lf_delimiter_cp :: binary:cp(),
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

%%%-----------------------------------------------------------------------------
%% BOUNDARY
%%%-----------------------------------------------------------------------------
-doc """
Read the boundary from a `Content-Type` field value.

The media type must be `multipart/*`. The boundary keeps its case.
""".
-spec boundary(binary()) -> {ok, binary()} | {error, boundary_error()}.
boundary(ContentType) ->
    case nhttp_media_type:parse_marked(ContentType) of
        {ok, #{type := <<"multipart">>, params := Params}} ->
            case [{Value, Mark} || {<<"boundary">>, Value, Mark} <- Params] of
                [] -> {error, missing_boundary};
                [{Value, plain}] -> valid_boundary(Value);
                [{_Value, quoted_pair}] -> {error, invalid_boundary};
                [_, _ | _] -> {error, invalid_boundary}
            end;
        {ok, #{type := _}} ->
            {error, not_multipart};
        {error, invalid_media_type} = Error ->
            Error
    end.

%%%-----------------------------------------------------------------------------
%% DECODING
%%%-----------------------------------------------------------------------------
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

-doc """
Make a decoder for the body of a `multipart/*` message with `Boundary`.

The boundary is checked again with the rule of `boundary/1`. A key outside
`t:limits/0` and a value that is not `t:limit/0` are `{invalid_limit, Key}`.
""".
-spec decoder(binary(), limits()) -> {ok, decoder()} | {error, decoder_error()}.
decoder(Boundary, Limits) ->
    maybe
        {ok, Boundary} ?= valid_boundary(Boundary),
        ok ?= valid_limits(Limits),
        Delimiter = <<"\r\n--", Boundary/binary>>,
        LfDelimiter = split(Delimiter, 1),
        {ok, #mp_dec{
            delimiter = Delimiter,
            lf_delimiter = LfDelimiter,
            lf_delimiter_cp = binary:compile_pattern(LfDelimiter),
            lf_cp = binary:compile_pattern(<<"\n">>),
            max_header_size = maps:get(max_header_size, Limits, infinity),
            max_headers_count = maps:get(max_headers_count, Limits, infinity),
            max_parts = maps:get(max_parts, Limits, infinity)
        }}
    end.

-doc """
Check that the body is valid. It ended with the close-delimiter, and no CR of
the close line waits for its LF.
""".
-spec finish(decoder()) -> ok | {error, truncated}.
finish(#mp_dec{phase = done}) ->
    ok;
finish(#mp_dec{phase = close, pending = none}) ->
    ok;
finish(#mp_dec{}) ->
    {error, truncated}.

%%%-----------------------------------------------------------------------------
%% ENCODING
%%%-----------------------------------------------------------------------------
-doc "The close-delimiter after the last body, with its CRLF.".
-spec close(binary()) -> {ok, iodata()} | {error, invalid_boundary}.
close(Boundary) ->
    maybe
        {ok, Boundary} ?= valid_boundary(Boundary),
        {ok, close_delimiter(Boundary)}
    end.

-doc """
The `Content-Type` field value of a `multipart/Subtype` body. The subtype is
a token. The boundary is a token, or a quoted-string when it holds a `bchar`
that is not a token octet (RFC 9110 Section 5.6.6). No `bchar` needs a
quoted-pair.
""".
-spec content_type(Subtype :: binary(), Boundary :: binary()) ->
    {ok, binary()} | {error, invalid_subtype | invalid_boundary}.
content_type(Subtype, Boundary) ->
    case {nhttp_headers:is_token(Subtype), valid_boundary(Boundary)} of
        {false, _} ->
            {error, invalid_subtype};
        {true, {error, invalid_boundary} = Error} ->
            Error;
        {true, {ok, Boundary}} ->
            case nhttp_headers:is_token(Boundary) of
                true ->
                    {ok, <<"multipart/", Subtype/binary, "; boundary=", Boundary/binary>>};
                false ->
                    {ok, <<"multipart/", Subtype/binary, "; boundary=\"", Boundary/binary, "\"">>}
            end
    end.

-doc "Encode a whole body. An empty list of parts is `no_parts`.".
-spec encode(binary(), [{part_headers(), iodata()}]) -> {ok, iodata()} | {error, encode_error()}.
encode(Boundary, Parts) ->
    maybe
        {ok, Boundary} ?= valid_boundary(Boundary),
        [_ | _] ?= Parts,
        encode_parts(Boundary, first, Parts, [])
    else
        {error, invalid_boundary} = Error -> Error;
        [] -> {error, no_parts}
    end.

-doc """
The size of the body that `encode/2` gives for parts of these sizes, for a
`Content-Length`. An empty list of parts is `no_parts`.
""".
-spec encoded_size(binary(), [{part_headers(), non_neg_integer()}]) ->
    {ok, non_neg_integer()} | {error, encode_error()}.
encoded_size(Boundary, Parts) ->
    maybe
        {ok, Boundary} ?= valid_boundary(Boundary),
        [_ | _] ?= Parts,
        size_parts(Boundary, first, Parts, 0)
    else
        {error, invalid_boundary} = Error -> Error;
        [] -> {error, no_parts}
    end.

-doc """
A new boundary: 24 octets of `crypto:strong_rand_bytes/1` in base64url
without padding. It has 32 octets, and each is a token octet and a `bchar`.
""".
-spec new_boundary() -> binary().
new_boundary() ->
    base64:encode(crypto:strong_rand_bytes(?BOUNDARY_RANDOM_OCTETS), #{
        mode => urlsafe, padding => false
    }).

-doc """
The delimiter line and the header block of one part, up to and with the
empty line. `first` is the first part of the body, and `next` is every
later part.
""".
-spec part_head(binary(), position(), part_headers()) ->
    {ok, iodata()} | {error, invalid_boundary | field_error()}.
part_head(Boundary, Position, Headers) ->
    maybe
        {ok, Boundary} ?= valid_boundary(Boundary),
        head(Boundary, Position, Headers)
    end.

%%%-----------------------------------------------------------------------------
%% INTERNAL - BOUNDARY
%%%-----------------------------------------------------------------------------
-spec bchars(binary(), binary()) -> {ok, binary()} | {error, invalid_boundary}.
bchars(
    <<C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16, Rest/binary>>, Value
) when
    ?IS_BCHAR(C1),
    ?IS_BCHAR(C2),
    ?IS_BCHAR(C3),
    ?IS_BCHAR(C4),
    ?IS_BCHAR(C5),
    ?IS_BCHAR(C6),
    ?IS_BCHAR(C7),
    ?IS_BCHAR(C8),
    ?IS_BCHAR(C9),
    ?IS_BCHAR(C10),
    ?IS_BCHAR(C11),
    ?IS_BCHAR(C12),
    ?IS_BCHAR(C13),
    ?IS_BCHAR(C14),
    ?IS_BCHAR(C15),
    ?IS_BCHAR(C16)
->
    bchars(Rest, Value);
bchars(<<C1, C2, C3, C4, Rest/binary>>, Value) when
    ?IS_BCHAR(C1),
    ?IS_BCHAR(C2),
    ?IS_BCHAR(C3),
    ?IS_BCHAR(C4)
->
    bchars(Rest, Value);
bchars(<<C, Rest/binary>>, Value) when ?IS_BCHAR(C) ->
    bchars(Rest, Value);
bchars(<<>>, Value) ->
    {ok, Value};
bchars(_Rest, _Value) ->
    {error, invalid_boundary}.

-spec valid_boundary(binary()) -> {ok, binary()} | {error, invalid_boundary}.
valid_boundary(Value) when
    byte_size(Value) >= 1,
    byte_size(Value) =< ?MAX_BOUNDARY_SIZE,
    binary_part(Value, byte_size(Value) - 1, 1) =/= <<$\s>>
->
    bchars(Value, Value);
valid_boundary(_Value) ->
    {error, invalid_boundary}.

%%%-----------------------------------------------------------------------------
%% INTERNAL - DECODING
%%%-----------------------------------------------------------------------------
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

-spec cr_before(binary(), non_neg_integer()) -> non_neg_integer().
cr_before(Input, Pos) when Pos > 0 ->
    case binary:at(Input, Pos - 1) of
        $\r -> Pos - 1;
        _ -> Pos
    end;
cr_before(_Input, 0) ->
    0.

-spec data(decoder(), binary(), [event()]) -> [event()].
data(_D, <<>>, Acc) -> Acc;
data(#mp_dec{phase = preamble}, _Octets, Acc) -> Acc;
data(#mp_dec{phase = body}, Octets, Acc) -> [{body, Octets} | Acc].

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

-spec end_of_part(decoder(), [event()]) -> [event()].
end_of_part(#mp_dec{phase = preamble}, Acc) -> Acc;
end_of_part(#mp_dec{phase = body}, Acc) -> [end_of_part | Acc].

-spec exceeds(non_neg_integer(), limit()) -> boolean().
exceeds(_Value, infinity) -> false;
exceeds(Value, Max) -> Value > Max.

-spec header_lines(binary(), non_neg_integer(), non_neg_integer(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
header_lines(Input, Off, Line, #mp_dec{lf_cp = Lf} = D, Acc) ->
    %% Line counts the octets of the line at Off that an earlier input left in the block.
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

-spec is_limit(term(), term()) -> boolean().
is_limit(Key, Value) when
    Key =:= max_header_size; Key =:= max_headers_count; Key =:= max_parts
->
    Value =:= infinity orelse (is_integer(Value) andalso Value > 0);
is_limit(_Key, _Value) ->
    false.

-spec lf_tail(binary(), non_neg_integer(), binary(), binary:cp()) -> non_neg_integer().
lf_tail(Input, From, LfDelimiter, Lf) ->
    Size = byte_size(Input),
    %% `--B` holds no CR and no LF, so a held tail holds one LF and at most the CR before it.
    case binary:match(Input, Lf, [{scope, {From, Size - From}}]) of
        nomatch ->
            Size;
        {Pos, 1} when
            binary_part(Input, Pos, Size - Pos) =:= binary_part(LfDelimiter, 0, Size - Pos)
        ->
            cr_before(Input, Pos);
        {Pos, 1} ->
            lf_tail(Input, Pos + 1, LfDelimiter, Lf)
    end.

-spec line_end(binary(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
line_end(<<>>, D, Acc) ->
    {ok, Acc, D};
line_end(<<$-, Rest/binary>>, #mp_dec{phase = delimiter, pending = dash} = D, Acc) ->
    step(Rest, D#mp_dec{phase = close, pending = none}, [done | Acc]);
line_end(<<$\n, Rest/binary>>, #mp_dec{phase = delimiter, pending = cr} = D, Acc) ->
    start_part(Rest, D, Acc);
line_end(<<$\n, _/binary>>, #mp_dec{phase = close, pending = cr} = D, Acc) ->
    {ok, Acc, D#mp_dec{phase = done, pending = none}};
line_end(<<_, _/binary>>, #mp_dec{pending = dash}, _Acc) ->
    {error, invalid_delimiter};
line_end(<<_, _/binary>>, #mp_dec{pending = cr}, _Acc) ->
    {error, invalid_delimiter};
line_end(<<$-, Rest/binary>>, #mp_dec{phase = delimiter, padding = 0} = D, Acc) ->
    line_end(Rest, D#mp_dec{pending = dash}, Acc);
line_end(<<$\r, Rest/binary>>, D, Acc) ->
    line_end(Rest, D#mp_dec{pending = cr}, Acc);
line_end(<<$\n, _/binary>>, _D, _Acc) ->
    {error, bare_lf};
line_end(<<C, Rest/binary>>, #mp_dec{padding = Padding} = D, Acc) when
    C =:= $\s; C =:= $\t
->
    case exceeds(Padding + 1, D#mp_dec.max_header_size) of
        true -> {error, header_too_large};
        false -> line_end(Rest, D#mp_dec{padding = Padding + 1}, Acc)
    end;
line_end(<<_, _/binary>>, _D, _Acc) ->
    {error, invalid_delimiter}.

-spec plus_one(limit()) -> limit().
plus_one(infinity) -> infinity;
plus_one(Max) -> Max + 1.

-spec scan(binary(), decoder(), [event()]) ->
    {ok, [event()], decoder()} | {error, decode_error()}.
scan(Input, #mp_dec{tail = <<>>, lf_delimiter_cp = Cp} = D, Acc) ->
    case binary:match(Input, Cp) of
        {Pos, Len} when Pos > 0 ->
            case binary:at(Input, Pos - 1) of
                $\r ->
                    Acc1 = end_of_part(D, data(D, binary:part(Input, 0, Pos - 1), Acc)),
                    step(split(Input, Pos + Len), D#mp_dec{phase = delimiter}, Acc1);
                _ ->
                    {error, bare_lf}
            end;
        {0, _Len} ->
            {error, bare_lf};
        nomatch ->
            Start = tail_start(Input, D),
            Tail = binary:copy(split(Input, Start)),
            {ok, data(D, binary:part(Input, 0, Start), Acc), D#mp_dec{tail = Tail, virtual = 0}}
    end;
scan(Input, #mp_dec{tail = Tail, virtual = Virtual, delimiter = Delimiter} = D, Acc) ->
    Skip =
        case Tail of
            <<$\r, _/binary>> -> 0;
            <<$\n, _/binary>> -> 1
        end,
    Rest = split(Delimiter, Skip + byte_size(Tail)),
    Need = byte_size(Rest),
    case binary:longest_common_prefix([Input, Rest]) of
        Need when Skip =:= 0 ->
            Acc1 = end_of_part(D, Acc),
            step(split(Input, Need), D#mp_dec{phase = delimiter, tail = <<>>, virtual = 0}, Acc1);
        Need ->
            {error, bare_lf};
        Common when Common =:= byte_size(Input) ->
            {ok, Acc, D#mp_dec{tail = <<Tail/binary, Input/binary>>}};
        _Common ->
            Acc1 = data(D, split(Tail, Virtual), Acc),
            scan(Input, D#mp_dec{tail = <<>>, virtual = 0}, Acc1)
    end.

-spec split(binary(), non_neg_integer()) -> binary().
split(Bin, Pos) ->
    binary:part(Bin, Pos, byte_size(Bin) - Pos).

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
    line_end(Input, D, Acc);
step(Input, #mp_dec{phase = close} = D, Acc) ->
    line_end(Input, D, Acc);
step(Input, #mp_dec{phase = headers} = D, Acc) ->
    header_lines(Input, 0, D#mp_dec.line, D, Acc).

-spec tail_start(binary(), decoder()) -> non_neg_integer().
tail_start(Input, #mp_dec{lf_delimiter = LfDelimiter, lf_cp = Lf}) ->
    Size = byte_size(Input),
    case binary:last(Input) of
        $\r -> Size - 1;
        _ -> lf_tail(Input, max(0, Size - byte_size(LfDelimiter) + 1), LfDelimiter, Lf)
    end.

-spec valid_limits(limits()) -> ok | {error, {invalid_limit, term()}}.
valid_limits(Limits) ->
    case [Key || Key := Value <- Limits, not is_limit(Key, Value)] of
        [] -> ok;
        [Key | _] -> {error, {invalid_limit, Key}}
    end.

%%%-----------------------------------------------------------------------------
%% INTERNAL - ENCODING
%%%-----------------------------------------------------------------------------
-spec close_delimiter(binary()) -> iodata().
close_delimiter(Boundary) ->
    [<<"\r\n--">>, Boundary, <<"--\r\n">>].

-spec dash_boundary(position()) -> binary().
dash_boundary(first) -> <<"--">>;
dash_boundary(next) -> <<"\r\n--">>.

-spec encode_parts(binary(), position(), [{part_headers(), iodata()}], iodata()) ->
    {ok, iodata()} | {error, field_error()}.
encode_parts(Boundary, Position, [{Headers, Body} | Parts], Acc) ->
    case head(Boundary, Position, Headers) of
        {ok, Head} -> encode_parts(Boundary, next, Parts, [Acc, Head, Body]);
        {error, Reason} -> {error, Reason}
    end;
encode_parts(Boundary, next, [], Acc) ->
    {ok, [Acc | close_delimiter(Boundary)]}.

-spec field_lines(part_headers(), binary:cp(), iodata()) ->
    {ok, iodata()} | {error, field_error()}.
field_lines([{Name, Value} | Headers], NonTchar, Acc) ->
    maybe
        ok ?= field_name(Name, NonTchar),
        ok ?= nhttp_headers:validate_field_value(Value),
        field_lines(Headers, NonTchar, [Acc, Name, <<": ">>, Value, ?CRLF])
    else
        {error, Reason} -> {error, {invalid_field, Reason, Name}}
    end;
field_lines([], _NonTchar, Acc) ->
    {ok, [Acc, ?CRLF]}.

-spec field_name(binary(), binary:cp()) -> ok | {error, nhttp_headers:field_name_error()}.
field_name(Name, NonTchar) ->
    %% A lowercase token passes validate_field_name/1, so only a failure needs the strict reason.
    case
        Name =/= <<>> andalso binary:match(Name, NonTchar) =:= nomatch andalso
            nhttp_headers:lower_field_name(Name) =:= Name
    of
        true -> ok;
        false -> strict_field_name(Name)
    end.

-spec head(binary(), position(), part_headers()) -> {ok, iodata()} | {error, field_error()}.
head(Boundary, Position, Headers) ->
    field_lines(
        Headers, nhttp_headers:non_tchar_pattern(), [dash_boundary(Position), Boundary, ?CRLF]
    ).

-spec size_parts(binary(), position(), [{part_headers(), non_neg_integer()}], non_neg_integer()) ->
    {ok, non_neg_integer()} | {error, field_error()}.
size_parts(Boundary, Position, [{Headers, BodySize} | Parts], Acc) ->
    case head(Boundary, Position, Headers) of
        {ok, Head} -> size_parts(Boundary, next, Parts, Acc + iolist_size(Head) + BodySize);
        {error, Reason} -> {error, Reason}
    end;
size_parts(Boundary, next, [], Acc) ->
    {ok, Acc + iolist_size(close_delimiter(Boundary))}.

-spec strict_field_name(binary()) -> {error, nhttp_headers:field_name_error()}.
strict_field_name(Name) ->
    case nhttp_headers:validate_field_name(Name) of
        ok -> {error, invalid_field_name_char};
        {error, Reason} -> {error, Reason}
    end.
