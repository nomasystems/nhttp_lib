%%%-----------------------------------------------------------------------------
-module(nhttp_fuzz_target).

-moduledoc """
Oracles and corpus storage for the wire-facing parsers.

The library is pure, so the oracle is simple. For any binary input, a parser
returns one of the shapes that its `-spec` declares. It does not raise, and it
does not ask the caller to spin.

Three properties hold for every target:

1. No exception escapes.
2. The return matches the declared result type, down to the tag of the value.
3. A `{more, N}` return has `N >= 1` and stays inside the bound that the
   target's limits imply. A `BytesConsumed` return is inside the input, and a
   `Rest` return is a proper suffix of the input that is strictly shorter.

A pass also reports which of the three declared shapes the parser took. The
suite counts them, because a generator that never gets past the first octet
exercises nothing.

A campaign writes what it finds into `test/fuzz/crashes/<target>/`, which the
suite does not replay. The corpus lives under `test/fuzz/corpus/<target>/` as
`.hex` files. A file
holds hexadecimal bytes, and a line that starts with `#` is a comment that
names the behaviour the seed covers. Hexadecimal text keeps a permanent git
artefact readable in a diff.
""".

-export([
    all/0,
    check/2,
    consumed_result/4,
    multipart_agree/2,
    rest_result/4,
    check_more/2,
    check_rest/2,
    corpus_root/0,
    corpus_dir/1,
    crashes_dir/1,
    load_corpus/1,
    read_seed/1,
    write_crash/3,
    format_hex/1
]).

-export_type([target/0, outcome/0, finding/0]).

-type target() ::
    h1 | h2_frame | h3_frame | hpack | qpack | ws_frame | ws_feed | accept_query | multipart.

-doc """
Which declared shape the parser returned. `parsed` is `{ok, _, _}`,
`incomplete` is `{more, _}`, and `refused` is `{error, _}`.
""".
-type outcome() :: parsed | incomplete | refused.

-type finding() ::
    {crash, error | exit | throw, term(), [term()]}
    | {undeclared_return, term()}
    | {bytes_consumed_out_of_range, term(), non_neg_integer()}
    | {non_positive_more, term()}
    | {more_exceeds_bound, pos_integer(), pos_integer()}
    | {rest_not_shorter, non_neg_integer(), non_neg_integer()}
    | {rest_not_a_suffix, non_neg_integer(), non_neg_integer()}
    | {bad_value_shape, term()}
    | {round_trip, term(), term()}
    | {chunking, term(), term()}.

-type result() :: {ok, outcome()} | {error, finding()}.
-type bound() :: pos_integer() | infinity.
-type shape() :: fun((term()) -> boolean()).

%% RFC 9113 Section 6.5.2 default, and the 9-octet frame header of Section 4.1.
-define(H2_MAX_FRAME_SIZE, 16384).
-define(H2_FRAME_HEADER_SIZE, 9).

%% The first reserved frame type of RFC 9114 Section 7.2.8, 0x1f * N + 0x21.
-define(H3_GREASE_FRAME_TYPE, 16#21).

%% RFC 6455 Section 5.2: a 2-octet header, an 8-octet length, a 4-octet key.
-define(WS_CAP, 65536).
-define(WS_MAX_HEADER, 14).

-define(H1_PEER, {{127, 0, 0, 1}, 12345}).

%% A capacity and a blocked stream budget above zero, so that the dynamic
%% table, the eviction path and the blocked stream path are all reachable.
-define(QPACK_CONFIG, #{max_table_capacity => 4096, max_blocked_streams => 8}).

%% RFC 9113 Section 6.5.2 default table size, and a decoded list bound that
%% keeps the `header_list_too_large` path reachable from a short input.
-define(HPACK_TABLE_SIZE, 4096).
-define(HPACK_DECODE_OPTS, #{max_list_size => 65536}).

%% Limits that a short input can reach, and pieces short enough that most
%% delimiters and header blocks span two of them.
-define(MULTIPART_LIMITS, #{max_header_size => 256, max_headers_count => 8, max_parts => 4}).
-define(MULTIPART_FALLBACK_BOUNDARY, <<"bnd">>).
-define(MULTIPART_MAX_PIECE, 16).

%%%-----------------------------------------------------------------------------
%%% TARGETS
%%%-----------------------------------------------------------------------------
-doc "Every target the harness drives, in the order the task file lists them.".
-spec all() -> [target(), ...].
all() ->
    [h1, h2_frame, h3_frame, hpack, qpack, ws_frame, ws_feed, accept_query, multipart].

-doc """
Drive one target with `Bin` and check every return against its `-spec`.

The HTTP/1.1 target drives `parse_request/2` and `parse_response/2`, because
the status line is where the integer conversion of `nhttp_msg:parse_status/1`
is reachable from the wire. The WebSocket target drives both roles, with and
without a frame size cap, because the cap is what bounds a `{more, N}`.
""".
-spec check(target(), binary()) -> result().
check(h1, Bin) ->
    Size = byte_size(Bin),
    Opts = h1_opts(),
    combine([
        fun() ->
            consumed_result(
                fun() -> nhttp_h1:parse_request(Bin, Opts) end, Size, infinity, fun is_request/1
            )
        end,
        fun() ->
            consumed_result(
                fun() -> nhttp_h1:parse_response(Bin, Opts) end, Size, infinity, fun is_response/1
            )
        end
    ]);
check(h2_frame, Bin) ->
    consumed_result(
        fun() -> nhttp_h2_frame:decode(Bin, ?H2_MAX_FRAME_SIZE) end,
        byte_size(Bin),
        ?H2_MAX_FRAME_SIZE + ?H2_FRAME_HEADER_SIZE,
        fun is_h2_frame/1
    );
check(h3_frame, Bin) ->
    Checks = [
        fun() ->
            rest_result(
                fun() -> nhttp_h3_frame:decode_header(Bin) end,
                Bin,
                infinity,
                fun is_h3_frame_header/1
            )
        end
        | [
            fun() -> payload_result(fun() -> nhttp_h3_frame:decode_payload(Type, Bin) end) end
         || Type <- h3_frame_types()
        ]
    ],
    maybe
        ok ?= findings_only(Checks),
        rest_result(fun() -> nhttp_h3_frame:decode(Bin) end, Bin, infinity, fun is_h3_frame/1)
    end;
check(hpack, Bin) ->
    hpack_block(Bin);
check(qpack, Bin) ->
    maybe
        {ok, Dec} ?= qpack_feed_encoder(Bin),
        qpack_field_section(Dec, Bin)
    end;
check(ws_frame, Bin) ->
    Capped = #{max_frame_size => ?WS_CAP},
    Bound = ?WS_CAP + ?WS_MAX_HEADER,
    combine([
        fun() -> ws_raw(Bin, client, #{}, infinity) end,
        fun() -> ws_raw(Bin, server, #{}, infinity) end,
        fun() -> ws_raw(Bin, client, Capped, Bound) end,
        fun() -> ws_raw(Bin, server, Capped, Bound) end
    ]);
check(ws_feed, Bin) ->
    Capped = #{max_message_size => ?WS_CAP},
    combine([
        fun() -> ws_feed(Bin, client, #{}) end,
        fun() -> ws_feed(Bin, server, #{}) end,
        fun() -> ws_feed(Bin, client, Capped) end,
        fun() -> ws_feed(Bin, server, Capped) end
    ]);
check(accept_query, Bin) ->
    accept_query(Bin);
check(multipart, Bin) ->
    multipart(Bin).

-spec h1_opts() -> nhttp_h1:opts().
h1_opts() ->
    #{scheme => http, peer => ?H1_PEER}.

-doc "Run every call of a target. The first finding wins, else the deepest outcome.".
-spec combine([fun(() -> result()), ...]) -> result().
combine(Calls) ->
    combine(Calls, refused).

-spec combine([fun(() -> result())], outcome()) -> result().
combine([], Deepest) ->
    {ok, Deepest};
combine([Call | Rest], Deepest) ->
    case Call() of
        {ok, Outcome} -> combine(Rest, deepest(Outcome, Deepest));
        {error, _Finding} = Error -> Error
    end.

-doc "Run checks whose outcome does not count, and keep only their findings.".
-spec findings_only([fun(() -> result())]) -> ok | {error, finding()}.
findings_only(Calls) ->
    case combine(Calls) of
        {ok, _Outcome} -> ok;
        {error, _Finding} = Error -> Error
    end.

-spec deepest(outcome(), outcome()) -> outcome().
deepest(parsed, _) -> parsed;
deepest(_, parsed) -> parsed;
deepest(incomplete, _) -> incomplete;
deepest(_, incomplete) -> incomplete;
deepest(refused, refused) -> refused.

%%%-----------------------------------------------------------------------------
%%% RESULT SHAPE CHECKS
%%%-----------------------------------------------------------------------------
-doc """
Check a parser that reports progress as a byte count.

`nhttp_h1:parse_request/2` and `nhttp_h2_frame:decode/2` both declare
`{ok, T, BytesConsumed :: pos_integer()} | {more, MinBytes :: pos_integer()}
| {error, Reason}`.
""".
-spec consumed_result(fun(() -> term()), non_neg_integer(), bound(), shape()) -> result().
consumed_result(Fun, Size, MoreBound, Shape) ->
    try Fun() of
        {ok, Value, N} when is_integer(N), N >= 1, N =< Size ->
            check_shape(Value, Shape);
        {ok, _Value, N} ->
            {error, {bytes_consumed_out_of_range, N, Size}};
        {more, N} ->
            check_more(N, MoreBound);
        {error, _Reason} ->
            {ok, refused};
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc """
Check a parser that reports progress as the unparsed tail.

`nhttp_h3_frame:decode/1` declares `{ok, T, Rest :: binary()}
| {more, pos_integer()} | {error, Reason}`.
""".
-spec rest_result(fun(() -> term()), binary(), bound(), shape()) -> result().
rest_result(Fun, Bin, MoreBound, Shape) ->
    try Fun() of
        {ok, Value, Rest} when is_binary(Rest) ->
            maybe
                {ok, parsed} ?= check_shape(Value, Shape),
                check_rest(Bin, Rest)
            end;
        {more, N} ->
            check_more(N, MoreBound);
        {error, _Reason} ->
            {ok, refused};
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc """
Feed one input to the QPACK encoder stream and return the decoder it leaves.

The encoder stream carries no outcome of its own, because it buffers what it
cannot yet parse and reports `{ok, _, []}` for almost every input. It is
driven for its crash and shape oracle, and for the dynamic table state that it
hands to the field section decode.
""".
-spec qpack_feed_encoder(binary()) -> {ok, nhttp_qpack:decoder()} | {error, finding()}.
qpack_feed_encoder(Bin) ->
    {ok, Dec0} = nhttp_qpack:new_decoder(?QPACK_CONFIG),
    try nhttp_qpack:feed_encoder_stream(Dec0, Bin) of
        {ok, Dec1, Unblocked} ->
            case is_unblocked_list(Unblocked) of
                true -> {ok, Dec1};
                false -> {error, {bad_value_shape, Unblocked}}
            end;
        {error, _Reason} ->
            {ok, Dec0};
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc """
Check `nhttp_hpack:decode/3`, which declares
`{ok, Headers, State} | {invalid_field, Reason, State} | {error, Reason}`.

`{invalid_field, _, _}` is a refusal that still carries a usable state, the
shape that RFC 9113 Section 4.3 asks for. The state it returns must decode a
following block, so the check drives the same input twice.
""".
-spec hpack_block(binary()) -> result().
hpack_block(Bin) ->
    {ok, State0} = nhttp_hpack:new(?HPACK_TABLE_SIZE),
    maybe
        {ok, State1, _} ?= hpack_decode(State0, Bin),
        {ok, _State2, Outcome} ?= hpack_decode(State1, Bin),
        {ok, Outcome}
    end.

-spec hpack_decode(nhttp_hpack:state(), binary()) ->
    {ok, nhttp_hpack:state(), outcome()} | {error, finding()}.
hpack_decode(State, Bin) ->
    try nhttp_hpack:decode(Bin, State, ?HPACK_DECODE_OPTS) of
        {ok, Headers, NewState} ->
            case is_field_lines(Headers) of
                true -> {ok, NewState, parsed};
                false -> {error, {bad_value_shape, Headers}}
            end;
        {invalid_field, Reason, NewState} when
            Reason =:= uppercase_header_name;
            Reason =:= invalid_header_name;
            Reason =:= invalid_header_value
        ->
            {ok, NewState, refused};
        {error, _Reason} ->
            {ok, State, refused};
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc """
Check `nhttp_qpack:decode_field_section/3`, which declares
`{ok, Decoder, DecoderStreamData :: iodata(), [{binary(), binary()}]}
| {blocked, Decoder} | {error, Reason}`.

`{blocked, _}` is the incomplete shape: the section names a dynamic table
entry that the encoder stream has not delivered.
""".
-spec qpack_field_section(nhttp_qpack:decoder(), binary()) -> result().
qpack_field_section(Dec, Bin) ->
    try nhttp_qpack:decode_field_section(Dec, 0, Bin) of
        {ok, _Dec1, DecData, FieldLines} ->
            case is_iodata(DecData) andalso is_field_lines(FieldLines) of
                true -> {ok, parsed};
                false -> {error, {bad_value_shape, {DecData, FieldLines}}}
            end;
        {blocked, _Dec1} ->
            {ok, incomplete};
        {error, _Reason} ->
            {ok, refused};
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-spec ws_raw(binary(), client | server, nhttp_ws_frame:frame_limits(), bound()) -> result().
ws_raw(Bin, Role, Limits, MoreBound) ->
    try nhttp_ws_frame:decode_raw(Bin, Role, Limits) of
        {ok, Fin, Opcode, Payload, Rest} when
            is_integer(Fin),
            Fin >= 0,
            Fin =< 1,
            is_integer(Opcode),
            Opcode >= 0,
            Opcode =< 15,
            is_binary(Payload),
            is_binary(Rest)
        ->
            check_rest(Bin, Rest);
        {ok, _Fin, _Opcode, _Payload, _Rest} = Other ->
            {error, {bad_value_shape, Other}};
        {more, N} ->
            check_more(N, MoreBound);
        {error, _Reason} ->
            {ok, refused};
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc """
Check `nhttp_ws:feed/2`, which declares `{ok, Messages, Decoder}
| {error, Reason, Messages}`.

The decoder keeps the bytes of an unfinished frame, so the check feeds the
same input twice and the decoder of the first call reaches the second. A call
that returns no message is `incomplete`.
""".
-spec ws_feed(binary(), client | server, nhttp_ws:ws_runtime_opts()) -> result().
ws_feed(Bin, Role, Opts) ->
    maybe
        {continue, Dec1, First} ?= ws_feed_call(Bin, nhttp_ws:decoder_new(Role, Opts)),
        {continue, _Dec2, Second} ?= ws_feed_call(Bin, Dec1),
        {ok, deepest(First, Second)}
    end.

-spec ws_feed_call(binary(), nhttp_ws:ws_decoder()) ->
    {continue, nhttp_ws:ws_decoder(), outcome()} | result().
ws_feed_call(Bin, Dec) ->
    try nhttp_ws:feed(Bin, Dec) of
        {ok, Msgs, Dec1} ->
            case is_ws_messages(Msgs) of
                true when Msgs =:= [] -> {continue, Dec1, incomplete};
                true -> {continue, Dec1, parsed};
                false -> {error, {bad_value_shape, Msgs}}
            end;
        {error, _Reason, Msgs} ->
            case is_ws_messages(Msgs) of
                true -> {ok, refused};
                false -> {error, {bad_value_shape, Msgs}}
            end;
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc """
Check `nhttp_accept_query:parse_value/1`, which declares
`{ok, [media_range()]} | {error, parse_error()}`.

The parser reads one whole field value, so it declares no `{more, _}`. A list
that it accepts must survive `encode/1` and a second parse unchanged.
""".
-spec accept_query(binary()) -> result().
accept_query(Bin) ->
    try nhttp_accept_query:parse_value(Bin) of
        {ok, []} ->
            {ok, parsed};
        {ok, [_ | _] = Ranges} ->
            maybe
                true ?= lists:all(fun is_media_range/1, Ranges) orelse {bad_value_shape, Ranges},
                {ok, Wire} ?= nhttp_accept_query:encode(Ranges),
                {ok, Ranges} ?= nhttp_accept_query:parse_value(Wire),
                {ok, parsed}
            else
                {bad_value_shape, _} = Shape -> {error, Shape};
                Other -> {error, {round_trip, Ranges, Other}}
            end;
        {error, Reason} ->
            case is_accept_query_error(Reason) of
                true -> {ok, refused};
                false -> {error, {bad_value_shape, Reason}}
            end;
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc """
Check `nhttp_multipart:decode/2` and `nhttp_multipart:finish/1`.

`decode/2` declares `{ok, [event()], decoder()} | {error, decode_error()}`,
and `finish/1` declares `ok | {error, truncated}`. The boundary is the first
line of an input that starts with `--`, else `bnd`, so a captured body decodes
with its own boundary.

The check feeds the input whole and in pieces whose sizes come from a hash of
the input. Without limits, both runs must give the same events and the same
reason. The decoder with limits is checked for its shapes only, because a limit
can stop an incomplete block before its first invalid octet arrives. The events
of each run follow `(headers, body*, end_of_part)*`, then `done`, and no
`{body, <<>>}` appears. `parsed` is a run that `finish/1` accepts, `incomplete` is
`{error, truncated}` from `finish/1`. An `incomplete` run ends after `done` only
when a CR of the close line waits for its LF.

A run that reached `done` is encoded again with `encode/2` and the boundary
that the decoder used, and the new octets must decode to the same events. A
run with zero parts must give `no_parts` from `encode/2`.
""".
-spec multipart(binary()) -> result().
multipart(Bin) ->
    Boundary = multipart_boundary(Bin),
    Pieces = multipart_pieces(Bin),
    maybe
        {ok, Whole} ?= multipart_run(Boundary, [Bin], #{}),
        {ok, Split} ?= multipart_run(Boundary, Pieces, #{}),
        ok ?= multipart_agree(Whole, Split),
        ok ?= multipart_reencode(multipart_used_boundary(Boundary), Whole),
        {ok, _Capped} ?= multipart_run(Boundary, Pieces, ?MULTIPART_LIMITS),
        {ok, element(1, Whole)}
    end.

-spec multipart_reencode(binary(), multipart_run()) -> ok | {error, finding()}.
multipart_reencode(Boundary, {parsed, Events}) ->
    Parts = multipart_parts_of(Events, []),
    case {Parts, nhttp_multipart:encode(Boundary, Parts)} of
        {[], {error, no_parts}} ->
            ok;
        {[_ | _], {ok, Wire}} ->
            case multipart_run(Boundary, [iolist_to_binary(Wire)], #{}) of
                {ok, {parsed, Events}} -> ok;
                {ok, Other} -> {error, {round_trip, Events, Other}};
                {error, _} = Error -> Error
            end;
        {_, Other} ->
            {error, {round_trip, Events, Other}}
    end;
multipart_reencode(_Boundary, {Outcome, _}) when Outcome =:= incomplete; Outcome =:= refused ->
    ok.

-spec multipart_used_boundary(binary()) -> binary().
multipart_used_boundary(Boundary) ->
    case nhttp_multipart:decoder(Boundary, #{}) of
        {ok, _} -> Boundary;
        {error, invalid_boundary} -> ?MULTIPART_FALLBACK_BOUNDARY
    end.

-spec multipart_parts_of([nhttp_multipart:event()], [{nhttp_lib:headers(), binary()}]) ->
    [{nhttp_lib:headers(), binary()}].
multipart_parts_of([{headers, Headers}, {body, Body}, end_of_part | Rest], Acc) ->
    multipart_parts_of(Rest, [{Headers, Body} | Acc]);
multipart_parts_of([{headers, Headers}, end_of_part | Rest], Acc) ->
    multipart_parts_of(Rest, [{Headers, <<>>} | Acc]);
multipart_parts_of([done], Acc) ->
    lists:reverse(Acc).

-doc "Two runs of one input must give the same outcome, the same events and the same reason.".
-spec multipart_agree(term(), term()) -> ok | {error, finding()}.
multipart_agree({Outcome, Events}, {Outcome, Events}) ->
    ok;
multipart_agree(Whole, Split) ->
    {error, {chunking, Whole, Split}}.

-spec multipart_boundary(binary()) -> binary().
multipart_boundary(<<"--", Rest/binary>>) ->
    Line =
        case binary:match(Rest, [<<"\r">>, <<"\n">>]) of
            nomatch -> Rest;
            {Pos, 1} -> binary:part(Rest, 0, Pos)
        end,
    Trimmed = trim_trailing_padding(Line),
    case binary:longest_common_suffix([Trimmed, <<"--">>]) of
        2 when byte_size(Trimmed) > 2 -> binary:part(Trimmed, 0, byte_size(Trimmed) - 2);
        _ -> Trimmed
    end;
multipart_boundary(_Bin) ->
    ?MULTIPART_FALLBACK_BOUNDARY.

-spec trim_trailing_padding(binary()) -> binary().
trim_trailing_padding(<<>>) ->
    <<>>;
trim_trailing_padding(Bin) ->
    case binary:last(Bin) of
        C when C =:= $\s; C =:= $\t -> trim_trailing_padding(binary:part(Bin, 0, byte_size(Bin) - 1));
        _ -> Bin
    end.

-spec multipart_pieces(binary()) -> [binary()].
multipart_pieces(Bin) ->
    Hash = erlang:phash2(Bin),
    multipart_pieces(Bin, rand:seed_s(exsss, {Hash, Hash bsr 8, Hash + 1}), []).

-spec multipart_pieces(binary(), rand:state(), [binary()]) -> [binary()].
multipart_pieces(<<>>, _S, Acc) ->
    lists:reverse(Acc);
multipart_pieces(Bin, S0, Acc) ->
    {Size, S1} = rand:uniform_s(?MULTIPART_MAX_PIECE, S0),
    Take = min(Size, byte_size(Bin)),
    <<Piece:Take/binary, Rest/binary>> = Bin,
    multipart_pieces(Rest, S1, [Piece | Acc]).

-type multipart_run() ::
    {parsed | incomplete, [nhttp_multipart:event()]} | {refused, nhttp_multipart:decode_error()}.

-spec multipart_run(binary(), [binary()], nhttp_multipart:limits()) ->
    {ok, multipart_run()} | {error, finding()}.
multipart_run(Boundary, Chunks, Limits) ->
    try nhttp_multipart:decoder(Boundary, Limits) of
        {ok, Dec} ->
            multipart_feed(Chunks, Dec, []);
        {error, invalid_boundary} ->
            multipart_run(?MULTIPART_FALLBACK_BOUNDARY, Chunks, Limits);
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-spec multipart_feed([binary()], nhttp_multipart:decoder(), [[nhttp_multipart:event()]]) ->
    {ok, multipart_run()} | {error, finding()}.
multipart_feed([], Dec, Acc) ->
    Events = lists:append(lists:reverse(Acc)),
    try nhttp_multipart:finish(Dec) of
        ok -> multipart_events(parsed, Events);
        {error, truncated} -> multipart_events(incomplete, Events);
        Other -> {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end;
multipart_feed([Chunk | Chunks], Dec, Acc) ->
    try nhttp_multipart:decode(Chunk, Dec) of
        {ok, Events, Dec1} when is_list(Events) ->
            multipart_feed(Chunks, Dec1, [Events | Acc]);
        {error, Reason} ->
            case is_multipart_error(Reason) of
                true -> {ok, {refused, Reason}};
                false -> {error, {bad_value_shape, Reason}}
            end;
        Other ->
            {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-spec multipart_events(parsed | incomplete, [term()]) -> {ok, multipart_run()} | {error, finding()}.
multipart_events(Outcome, Events) ->
    case {Outcome, multipart_parts(Events)} of
        {parsed, done} -> {ok, {parsed, multipart_collapse(Events)}};
        {incomplete, Shape} when Shape =:= open; Shape =:= done ->
            {ok, {incomplete, multipart_collapse(Events)}};
        {_, _} -> {error, {bad_value_shape, {Outcome, Events}}}
    end.

-spec multipart_parts([term()]) -> done | open | bad.
multipart_parts([{headers, Headers} | Rest]) ->
    case lists:all(fun is_part_header/1, Headers) of
        true -> multipart_part_body(Rest);
        false -> bad
    end;
multipart_parts([done]) ->
    done;
multipart_parts([]) ->
    open;
multipart_parts(_Events) ->
    bad.

-spec multipart_part_body([term()]) -> done | open | bad.
multipart_part_body([{body, Body} | Rest]) when is_binary(Body), byte_size(Body) > 0 ->
    multipart_part_body(Rest);
multipart_part_body([end_of_part | Rest]) ->
    multipart_parts(Rest);
multipart_part_body([]) ->
    open;
multipart_part_body(_Events) ->
    bad.

-spec multipart_collapse([nhttp_multipart:event()]) -> [nhttp_multipart:event()].
multipart_collapse([{body, A}, {body, B} | Rest]) ->
    multipart_collapse([{body, <<A/binary, B/binary>>} | Rest]);
multipart_collapse([Event | Rest]) ->
    [Event | multipart_collapse(Rest)];
multipart_collapse([]) ->
    [].

-spec is_part_header(term()) -> boolean().
is_part_header({Name, Value}) when is_binary(Name), is_binary(Value), byte_size(Name) > 0 ->
    nhttp_headers:to_lower(Name) =:= Name;
is_part_header(_) ->
    false.

-spec is_multipart_error(term()) -> boolean().
is_multipart_error(invalid_delimiter) -> true;
is_multipart_error(bare_lf) -> true;
is_multipart_error(invalid_header) -> true;
is_multipart_error(header_too_large) -> true;
is_multipart_error(too_many_headers) -> true;
is_multipart_error(too_many_parts) -> true;
is_multipart_error(truncated) -> true;
is_multipart_error(_) -> false.

-doc "A `{more, N}` return must ask for at least one byte, and never for more than the bound.".
-spec check_more(term(), bound()) -> result().
check_more(N, infinity) when is_integer(N), N >= 1 ->
    {ok, incomplete};
check_more(N, Bound) when is_integer(N), N >= 1, N =< Bound ->
    {ok, incomplete};
check_more(N, Bound) when is_integer(N), N >= 1 ->
    {error, {more_exceeds_bound, N, Bound}};
check_more(N, _Bound) ->
    {error, {non_positive_more, N}}.

-doc "Check a decoder that reads a whole payload and returns `{ok, T} | {error, Reason}`.".
-spec payload_result(fun(() -> term())) -> result().
payload_result(Fun) ->
    try Fun() of
        {ok, Frame} -> check_shape(Frame, fun is_h3_frame/1);
        {error, _Reason} -> {ok, refused};
        Other -> {error, {undeclared_return, Other}}
    catch
        Class:Reason:Stack -> {error, {crash, Class, Reason, Stack}}
    end.

-doc "An unparsed tail must be a proper suffix of the input and strictly shorter than it.".
-spec check_rest(binary(), binary()) -> result().
check_rest(Bin, Rest) when byte_size(Rest) >= byte_size(Bin) ->
    {error, {rest_not_shorter, byte_size(Rest), byte_size(Bin)}};
check_rest(Bin, Rest) when
    binary_part(Bin, byte_size(Bin) - byte_size(Rest), byte_size(Rest)) =:= Rest
->
    {ok, parsed};
check_rest(Bin, Rest) ->
    {error, {rest_not_a_suffix, byte_size(Rest), byte_size(Bin)}}.

-spec check_shape(term(), shape()) -> result().
check_shape(Value, Shape) ->
    case Shape(Value) of
        true -> {ok, parsed};
        false -> {error, {bad_value_shape, Value}}
    end.

%%%-----------------------------------------------------------------------------
%%% DECLARED VALUE SHAPES
%%%
%%% A parser that returns a value outside its own union is as much a defect as
%%% one that raises, so every tag is named here rather than accepted by
%%% `is_tuple/1`.
%%%-----------------------------------------------------------------------------
-spec is_request(term()) -> boolean().
is_request(#{method := _, path := _, scheme := _, authority := _, headers := H}) -> is_list(H);
is_request(_) -> false.

-spec is_response(term()) -> boolean().
is_response(#{status := S, headers := H}) -> is_integer(S) andalso is_list(H);
is_response(_) -> false.

-spec is_h2_frame(term()) -> boolean().
is_h2_frame(preface) -> true;
is_h2_frame(settings_ack) -> true;
is_h2_frame({data, _StreamId, _Fin, Payload}) -> is_binary(Payload);
is_h2_frame({headers, _StreamId, _Fin, _EndHeaders, Block}) -> is_binary(Block);
is_h2_frame({headers, _StreamId, _Fin, _EndHeaders, _Priority, Block}) -> is_binary(Block);
is_h2_frame({priority, _StreamId, _Priority}) -> true;
is_h2_frame({rst_stream, _StreamId, _ErrorCode}) -> true;
is_h2_frame({settings, Settings}) -> is_map(Settings);
is_h2_frame({push_promise, _StreamId, _Fin, _PromisedId, Block}) -> is_binary(Block);
is_h2_frame({ping, Data}) -> is_binary(Data);
is_h2_frame({ping_ack, Data}) -> is_binary(Data);
is_h2_frame({goaway, _LastStreamId, _ErrorCode, Debug}) -> is_binary(Debug);
is_h2_frame({window_update, Increment}) -> is_integer(Increment);
is_h2_frame({window_update, _StreamId, Increment}) -> is_integer(Increment);
is_h2_frame({continuation, _StreamId, _EndHeaders, Block}) -> is_binary(Block);
is_h2_frame({unknown, Type}) -> is_integer(Type);
is_h2_frame(_) -> false.

-spec is_field_lines(term()) -> boolean().
is_field_lines(Lines) when is_list(Lines) -> lists:all(fun is_field_line/1, Lines);
is_field_lines(_) -> false.

-spec is_field_line(term()) -> boolean().
is_field_line({Name, Value}) -> is_binary(Name) andalso is_binary(Value);
is_field_line(_) -> false.

-spec is_unblocked_list(term()) -> boolean().
is_unblocked_list(Results) when is_list(Results) -> lists:all(fun is_unblocked/1, Results);
is_unblocked_list(_) -> false.

-spec is_unblocked(term()) -> boolean().
is_unblocked({StreamId, DecData, Lines}) ->
    is_integer(StreamId) andalso is_iodata(DecData) andalso is_field_lines(Lines);
is_unblocked(_) ->
    false.

-spec is_iodata(term()) -> boolean().
is_iodata(Term) ->
    try iolist_size(Term) of
        _ -> true
    catch
        _:_ -> false
    end.

-spec is_ws_messages(term()) -> boolean().
is_ws_messages(Msgs) when is_list(Msgs) -> lists:all(fun is_ws_message/1, Msgs);
is_ws_messages(_) -> false.

-spec is_ws_message(term()) -> boolean().
is_ws_message({text, Payload}) -> is_binary(Payload);
is_ws_message({binary, Payload}) -> is_binary(Payload);
is_ws_message({ping, Payload}) -> is_binary(Payload);
is_ws_message({pong, Payload}) -> is_binary(Payload);
is_ws_message({close, Code, Reason}) -> is_integer(Code) andalso is_binary(Reason);
is_ws_message(ping) -> true;
is_ws_message(pong) -> true;
is_ws_message(close) -> true;
is_ws_message(_) -> false.

-spec is_media_range(term()) -> boolean().
is_media_range(#{type := Type, subtype := Subtype, params := Params}) ->
    is_binary(Type) andalso is_binary(Subtype) andalso is_field_lines(Params);
is_media_range(_) ->
    false.

-spec is_accept_query_error(term()) -> boolean().
is_accept_query_error(not_ascii) -> true;
is_accept_query_error({sf_syntax, N}) -> is_integer(N) andalso N >= 0;
is_accept_query_error({unsupported_item, N}) -> is_integer(N) andalso N >= 0;
is_accept_query_error({unsupported_parameter, N}) -> is_integer(N) andalso N >= 0;
is_accept_query_error({not_media_range, Member}) -> is_binary(Member);
is_accept_query_error(_) -> false.

-spec is_h3_frame(term()) -> boolean().
is_h3_frame({data, Payload}) -> is_binary(Payload);
is_h3_frame({headers, Block}) -> is_binary(Block);
is_h3_frame({cancel_push, PushId}) -> is_integer(PushId);
is_h3_frame({settings, Settings}) -> is_map(Settings);
is_h3_frame({push_promise, PushId, Section}) -> is_integer(PushId) andalso is_binary(Section);
is_h3_frame({goaway, Id}) -> is_integer(Id);
is_h3_frame({max_push_id, PushId}) -> is_integer(PushId);
is_h3_frame({unknown, Type, Payload}) -> is_integer(Type) andalso is_binary(Payload);
is_h3_frame(_) -> false.

-spec is_h3_frame_header(term()) -> boolean().
is_h3_frame_header({Type, Length}) when is_integer(Length), Length >= 0 ->
    lists:member(Type, h3_frame_types()) orelse is_unknown_h3_frame_type(Type);
is_h3_frame_header(_) ->
    false.

-spec is_unknown_h3_frame_type(term()) -> boolean().
is_unknown_h3_frame_type({unknown, Type}) -> is_integer(Type) andalso Type >= 0;
is_unknown_h3_frame_type(_) -> false.

-doc "Every frame type of `t:nhttp_h3_frame:frame_type/0`, with one unknown type.".
-spec h3_frame_types() -> [nhttp_h3_frame:frame_type()].
h3_frame_types() ->
    [data, headers, cancel_push, settings, push_promise, goaway, max_push_id, {unknown, ?H3_GREASE_FRAME_TYPE}].

%%%-----------------------------------------------------------------------------
%%% CORPUS
%%%-----------------------------------------------------------------------------
-doc "Absolute path of the corpus tree.".
-spec corpus_root() -> file:filename().
corpus_root() ->
    filename:join([project_root(), "test", "fuzz", "corpus"]).

-doc "Absolute path of one target's corpus directory.".
-spec corpus_dir(target()) -> file:filename().
corpus_dir(Target) ->
    filename:join(corpus_root(), atom_to_list(Target)).

-doc "Read every seed of one target, sorted by file name.".
-spec load_corpus(target()) -> [{file:filename(), binary()}].
load_corpus(Target) ->
    Files = lists:sort(filelib:wildcard(filename:join(corpus_dir(Target), "*.hex"))),
    [{File, read_seed(File)} || File <- Files].

-doc "Read one `.hex` seed file. Comment lines and white space are dropped.".
-spec read_seed(file:filename()) -> binary().
read_seed(Path) ->
    {ok, Text} = file:read_file(Path),
    Lines = binary:split(Text, [<<"\n">>], [global]),
    Hex = <<<<(strip_space(Line))/binary>> || Line <- Lines, not is_comment(Line)>>,
    binary:decode_hex(Hex).

-doc "Absolute path of one target's quarantine directory.".
-spec crashes_dir(target()) -> file:filename().
crashes_dir(Target) ->
    filename:join([project_root(), "test", "fuzz", "crashes", atom_to_list(Target)]).

-doc """
Write a crashing input into the target's quarantine directory and return the
path.

A campaign writes here, not into the corpus. The corpus is a CI gate, so a
known crasher inside it makes `make test` red in every session until the fix
lands. The fix promotes its reproduction into `corpus/`, where it becomes the
regression check.
""".
-spec write_crash(target(), binary(), iodata()) -> file:filename().
write_crash(Target, Input, Comment) ->
    Dir = crashes_dir(Target),
    ok = filelib:ensure_path(Dir),
    Digest = binary:encode_hex(binary:part(crypto:hash(sha256, Input), 0, 8), lowercase),
    Path = filename:join(Dir, "crash_" ++ binary_to_list(Digest) ++ ".hex"),
    ok = file:write_file(Path, ["# ", Comment, "\n", format_hex(Input), "\n"]),
    Path.

-doc "Render bytes as hexadecimal text, wrapped at 64 characters.".
-spec format_hex(binary()) -> iodata().
format_hex(Bin) ->
    wrap(binary:encode_hex(Bin, lowercase)).

-spec wrap(binary()) -> [binary()].
wrap(<<Head:64/binary, Tail/binary>>) ->
    [Head, <<"\n">> | wrap(Tail)];
wrap(Tail) ->
    [Tail].

-spec is_comment(binary()) -> boolean().
is_comment(<<"#", _/binary>>) -> true;
is_comment(_) -> false.

-spec strip_space(binary()) -> binary().
strip_space(Line) ->
    <<<<C>> || <<C>> <= Line, C =/= $\s, C =/= $\t, C =/= $\r>>.

%%%-----------------------------------------------------------------------------
%%% PROJECT ROOT
%%%-----------------------------------------------------------------------------
-spec project_root() -> file:filename().
project_root() ->
    find_project_root(filename:dirname(code:which(?MODULE))).

-spec find_project_root(file:filename()) -> file:filename().
find_project_root(Dir) ->
    case filelib:is_file(filename:join(Dir, "rebar.config")) of
        true ->
            Dir;
        false ->
            case filename:dirname(Dir) of
                Dir -> Dir;
                Parent -> find_project_root(Parent)
            end
    end.
