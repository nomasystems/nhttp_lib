%%%-----------------------------------------------------------------------------
-module(nhttp_h2_props).

-moduledoc """
HTTP/2 Protocol Layer Property Tests.

These properties are run via nhttp_props_SUITE.
""".

-include_lib("triq/include/triq.hrl").

-spec answers_ping(nhttp_h2:conn()) -> boolean().
answers_ping(Conn) ->
    Ping = <<8:24, 16#06:8, 16#00:8, 0:32, "pingpong">>,
    Pong = <<8:24, 16#06:8, 16#01:8, 0:32, "pingpong">>,
    case recv_chunks(Conn, [Ping], [], []) of
        {ok, [{ping, <<"pingpong">>}], _, Pong} -> true;
        _ -> false
    end.

-spec apply_flow_op(
    {send | stream_credit | connection_credit, non_neg_integer()},
    nhttp_lib:stream_id(),
    {non_neg_integer(), non_neg_integer(), non_neg_integer(), nhttp_h2:conn()}
) -> {non_neg_integer(), non_neg_integer(), non_neg_integer(), nhttp_h2:conn()}.
apply_flow_op({send, Size}, StreamId, {Sent, StreamCredit, ConnCredit, Conn}) ->
    Data = binary:copy(<<0>>, Size),
    case nhttp_h2:send_data(Conn, StreamId, Data, nofin) of
        {ok, NewConn, Frame} ->
            {Sent + payload_size(Frame), StreamCredit, ConnCredit, NewConn};
        {partial, NewConn, Frame, _Rest, nofin, _Window} ->
            {Sent + payload_size(Frame), StreamCredit, ConnCredit, NewConn}
    end;
apply_flow_op({stream_credit, Increment}, StreamId, {Sent, StreamCredit, ConnCredit, Conn}) ->
    {ok, Frame} = nhttp_h2_frame:window_update(StreamId, Increment),
    {ok, [{window_update, StreamId, Increment}], NewConn} =
        nhttp_h2:recv(Conn, iolist_to_binary(Frame)),
    {Sent, StreamCredit + Increment, ConnCredit, NewConn};
apply_flow_op({connection_credit, Increment}, _StreamId, {Sent, StreamCredit, ConnCredit, Conn}) ->
    {ok, Frame} = nhttp_h2_frame:window_update(Increment),
    {ok, [{window_update, 0, Increment}], NewConn} =
        nhttp_h2:recv(Conn, iolist_to_binary(Frame)),
    {Sent, StreamCredit, ConnCredit + Increment, NewConn}.

-spec binaries(iodata(), [binary()]) -> [binary()].
binaries(Bin, Acc) when is_binary(Bin) ->
    [Bin | Acc];
binaries([Head | Tail], Acc) ->
    binaries(Tail, binaries(Head, Acc));
binaries([], Acc) ->
    Acc;
binaries(Byte, Acc) when is_integer(Byte) ->
    Acc.

-spec body_form(binary | flat | nested, binary(), [non_neg_integer()]) -> iodata().
body_form(binary, Parent, _Cuts) ->
    Parent;
body_form(flat, Parent, Cuts) ->
    pieces(Parent, Cuts);
body_form(nested, Parent, Cuts) ->
    [nest(Piece) || Piece <- pieces(Parent, Cuts)].

-spec body_gen() -> triq_dom:domain().
body_gen() ->
    ?LET(
        {Size, Seed, Cuts, Form},
        {int(0, 150000), int(0, 255), list(int(0, 150000)), oneof([binary, flat, nested])},
        begin
            Parent = numbered_parent(Size, Seed),
            {Parent, body_form(Form, Parent, lists:usort([Cut || Cut <- Cuts, Cut < Size]))}
        end
    ).

-spec byte_continuations(binary(), nhttp_lib:stream_id(), [iodata()]) -> [iodata()].
byte_continuations(<<B>>, StreamId, Acc) ->
    lists:reverse([continuation_frame(StreamId, fin, <<B>>) | Acc]);
byte_continuations(<<B, Rest/binary>>, StreamId, Acc) ->
    byte_continuations(Rest, StreamId, [continuation_frame(StreamId, nofin, <<B>>) | Acc]).

-spec ceil_div(non_neg_integer(), pos_integer()) -> non_neg_integer().
ceil_div(N, D) ->
    (N + D - 1) div D.

-spec chunk_binary(binary(), pos_integer()) -> [binary()].
chunk_binary(<<>>, _ChunkSize) ->
    [<<>>];
chunk_binary(Bin, ChunkSize) when byte_size(Bin) =< ChunkSize ->
    [Bin];
chunk_binary(Bin, ChunkSize) ->
    <<Head:ChunkSize/binary, Rest/binary>> = Bin,
    [Head | chunk_binary(Rest, ChunkSize)].

-spec client_with_server_preface() -> nhttp_h2:conn().
client_with_server_preface() ->
    client_with_server_preface(#{}).

-spec client_with_server_preface(nhttp_h2:settings()) -> nhttp_h2:conn().
client_with_server_preface(LocalSettings) ->
    {ok, Settings} = nhttp_h2_frame:settings(#{}),
    {ok, [{settings, #{}}], Conn, _Ack} =
        nhttp_h2:recv(nhttp_h2:new(client, LocalSettings), iolist_to_binary(Settings)),
    Conn.

-spec continuation_frame(nhttp_lib:stream_id(), fin | nofin, binary()) -> iodata().
continuation_frame(StreamId, EndHeaders, Block) ->
    {ok, Frame} = nhttp_h2_frame:continuation(StreamId, EndHeaders, Block),
    Frame.

-spec custom_header_gen() -> triq_dom:domain().
custom_header_gen() ->
    ?LET(
        {Name, Value},
        {header_name_gen(), header_value_gen()},
        {Name, Value}
    ).

-spec data_events_carry([nhttp_h2:event()], nhttp_lib:stream_id(), binary()) -> boolean().
data_events_carry(Events, StreamId, Data) ->
    Fins = [Fin || {data, Id, _, Fin} <- Events, Id =:= StreamId],
    Payloads = [Payload || {data, Id, Payload, _} <- Events, Id =:= StreamId],
    length(Events) =:= length(Fins) andalso
        Fins =:= lists:duplicate(length(Fins) - 1, nofin) ++ [fin] andalso
        iolist_to_binary(Payloads) =:= Data.

-spec data_gen() -> triq_dom:domain().
data_gen() ->
    ?LET(
        Size,
        int(0, 65535),
        binary(Size)
    ).

-spec decode_data_frames(iodata()) -> [{nhttp_lib:stream_id(), nhttp_h2:fin(), binary()}].
decode_data_frames(Frames) ->
    decode_data_frames_bin(iolist_to_binary(Frames)).

-spec decode_data_frames_bin(binary()) -> [{nhttp_lib:stream_id(), nhttp_h2:fin(), binary()}].
decode_data_frames_bin(<<>>) ->
    [];
decode_data_frames_bin(Bin) ->
    {ok, {data, StreamId, Fin, Payload}, Consumed} = nhttp_h2_frame:decode(Bin),
    <<_:Consumed/binary, Rest/binary>> = Bin,
    [{StreamId, Fin, Payload} | decode_data_frames_bin(Rest)].

-spec encode_continuations([binary()], nhttp_lib:stream_id(), [iodata()]) -> [iodata()].
encode_continuations([Last], StreamId, Acc) ->
    lists:reverse([continuation_frame(StreamId, fin, Last) | Acc]);
encode_continuations([Chunk | Rest], StreamId, Acc) ->
    encode_continuations(Rest, StreamId, [continuation_frame(StreamId, nofin, Chunk) | Acc]).

-spec every_pending_stream_gets_a_turn(
    nhttp_h2:conn(), [nhttp_lib:stream_id()], [pos_integer()]
) -> boolean().
every_pending_stream_gets_a_turn(_Conn, _Ids, []) ->
    true;
every_pending_stream_gets_a_turn(Conn, Ids, [Grant | Grants]) ->
    Pending = [Id || Id <- Ids, nhttp_h2:send_buffer_bytes(Conn, Id) > 0],
    FullPass = lists:sum([min(nhttp_h2:send_buffer_bytes(Conn, Id), 16384) || Id <- Pending]),
    {ok, Frame} = nhttp_h2_frame:window_update(Grant),
    {Events, NewConn, Out} =
        case nhttp_h2:recv(Conn, iolist_to_binary(Frame)) of
            {ok, Evs, C} -> {Evs, C, <<>>};
            {ok, Evs, C, O} -> {Evs, C, iolist_to_binary(O)}
        end,
    Decoded = decode_data_frames(Out),
    FrameIds = [Id || {Id, _, _} <- Decoded],
    Turns = min(length(FrameIds), length(Pending)),
    {Firsts, _} = lists:split(Turns, FrameIds),
    Sent = [
        {Id, lists:sum([byte_size(P) || {I, _, P} <- Decoded, I =:= Id])}
     || Id <- lists:usort(FrameIds)
    ],
    DataSent = lists:sort([{Id, Bytes} || {data_sent, Id, Bytes, _} <- Events]),
    length(lists:usort(Firsts)) =:= Turns andalso
        lists:usort(FrameIds) -- Pending =:= [] andalso
        (Grant < FullPass orelse Pending -- lists:usort(FrameIds) =:= []) andalso
        lists:all(fun({_, _, P}) -> byte_size(P) =< 16384 end, Decoded) andalso
        Sent =:= DataSent andalso
        every_pending_stream_gets_a_turn(NewConn, Ids, Grants).

-spec exhaust_connection_window(nhttp_h2:conn()) -> nhttp_h2:conn().
exhaust_connection_window(Conn0) ->
    {Conn1, [StreamId]} = open_credited_streams(Conn0, 1),
    Window = nhttp_h2:connection_send_window(Conn1),
    {ok, Conn2, _} = nhttp_h2:send_data(Conn1, StreamId, binary:copy(<<0>>, Window), nofin),
    0 = nhttp_h2:connection_send_window(Conn2),
    Conn2.

-spec extra_header_gen() -> triq_dom:domain().
extra_header_gen() ->
    oneof([
        {<<"accept">>, <<"*/*">>},
        {<<"accept-encoding">>, <<"gzip, deflate">>},
        {<<"content-type">>, <<"application/json">>},
        {<<"user-agent">>, <<"nhttp/1.0">>},
        {<<"cache-control">>, <<"no-cache">>},
        custom_header_gen()
    ]).

-spec extra_headers_gen() -> triq_dom:domain().
extra_headers_gen() ->
    ?LET(
        N,
        int(0, 5),
        [extra_header_gen() || _ <- lists:seq(1, N)]
    ).

-spec fins([{nhttp_lib:stream_id(), nhttp_h2:fin(), binary()}]) -> [nhttp_h2:fin()].
fins(Decoded) ->
    [Fin || {_, Fin, _} <- Decoded].

-spec flow_op_gen() -> triq_dom:domain().
flow_op_gen() ->
    oneof([
        {send, int(0, 40000)},
        {stream_credit, int(1, 100000)},
        {connection_credit, int(1, 100000)}
    ]).

-spec follow_up_frame(
    nhttp_lib:stream_id(),
    {window_update, pos_integer()} | {data, binary()} | rst_stream | priority | trailers
) -> binary().
follow_up_frame(StreamId, {window_update, Increment}) ->
    {ok, Frame} = nhttp_h2_frame:window_update(StreamId, Increment),
    Frame;
follow_up_frame(StreamId, {data, Payload}) ->
    {ok, Frame} = nhttp_h2_frame:data(StreamId, fin, Payload),
    iolist_to_binary(Frame);
follow_up_frame(StreamId, rst_stream) ->
    {ok, Frame} = nhttp_h2_frame:rst_stream(StreamId, cancel),
    Frame;
follow_up_frame(StreamId, priority) ->
    Priority = #{exclusive => false, stream_dependency => 0, weight => 16},
    {ok, Frame} = nhttp_h2_frame:priority(StreamId, Priority),
    iolist_to_binary(Frame);
follow_up_frame(StreamId, trailers) ->
    {ok, Frame} = nhttp_h2_frame:headers(StreamId, fin, fin, literal_plain(<<"x-t">>, <<"1">>)),
    iolist_to_binary(Frame).

-spec follow_up_gen() -> triq_dom:domain().
follow_up_gen() ->
    oneof([
        ?LET(Increment, int(1, 65535), {window_update, Increment}),
        ?LET(Size, int(0, 64), {data, binary:copy(<<"d">>, Size)}),
        rst_stream,
        priority,
        trailers
    ]).

-spec header_name_gen() -> triq_dom:domain().
header_name_gen() ->
    ?LET(
        Chars,
        non_empty(list(int($a, $z))),
        begin
            Limited = lists:sublist(Chars, 20),
            list_to_binary([<<"x-">>, Limited])
        end
    ).

-spec header_value_char_gen() -> triq_dom:domain().
header_value_char_gen() ->
    frequency([
        {10, int($a, $z)},
        {5, int($A, $Z)},
        {3, int($0, $9)},
        {2, oneof([$\s, $-, $_, $.])}
    ]).

-doc """
RFC 9110 Section 5.5: `field-content' neither starts nor ends with SP or
HTAB. RFC 9113 Section 8.2.1 makes a value that does malformed, so the
roundtrip generator must not draw one.
""".
-spec header_value_gen() -> triq_dom:domain().
header_value_gen() ->
    ?LET(
        Chars,
        list(header_value_char_gen()),
        string:trim(list_to_binary(lists:sublist(Chars, 50)), both, [$\s])
    ).

-spec headers_frame(nhttp_lib:stream_id(), fin | nofin, fin | nofin, binary()) -> iodata().
headers_frame(StreamId, EndStream, EndHeaders, Block) ->
    {ok, Frame} = nhttp_h2_frame:headers(StreamId, EndStream, EndHeaders, Block),
    Frame.

-spec is_protocol_error(nhttp_h2:recv_result()) -> boolean().
is_protocol_error({error, {connection_error, protocol_error, _}}) -> true;
is_protocol_error(_) -> false.

-spec literal_magic() -> binary().
literal_magic() ->
    <<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n">>.

-spec literal_plain(binary(), binary()) -> binary().
literal_plain(Name, Value) ->
    <<16#00, (byte_size(Name)), Name/binary, (byte_size(Value)), Value/binary>>.

-spec malformed_frames(nhttp_lib:stream_id(), nhttp_h2:fin(), boolean(), binary()) -> binary().
malformed_frames(StreamId, EndStream, false, Block) ->
    {ok, Frame} = nhttp_h2_frame:headers(StreamId, EndStream, fin, Block),
    iolist_to_binary(Frame);
malformed_frames(StreamId, EndStream, true, Block) ->
    {ok, Frames} = nhttp_h2_frame:headers_with_continuation(
        StreamId, EndStream, Block, byte_size(Block) div 2
    ),
    iolist_to_binary(Frames).

-spec malformed_section_gen() -> triq_dom:domain().
malformed_section_gen() ->
    oneof([
        ?LET(Value, malformed_value_gen(), minimal_request(literal_plain(<<"x-v">>, Value))),
        minimal_request(literal_plain(<<"X-Up">>, <<"v">>)),
        minimal_request(literal_plain(<<"connection">>, <<"close">>)),
        minimal_request(literal_plain(<<"te">>, <<"gzip">>)),
        <<16#82, 16#86>>
    ]).

-spec malformed_value_gen() -> triq_dom:domain().
malformed_value_gen() ->
    oneof([
        ?LET({Edge, Body}, {oneof([$\s, $\t]), value_body_gen()}, <<Edge, Body/binary>>),
        ?LET({Edge, Body}, {oneof([$\s, $\t]), value_body_gen()}, <<Body/binary, Edge>>),
        ?LET(
            {Octet, Head, Tail},
            {oneof([16#00, $\r, $\n]), value_body_gen(), value_body_gen()},
            <<Head/binary, Octet, Tail/binary>>
        )
    ]).

-spec method_gen() -> triq_dom:domain().
method_gen() ->
    oneof([<<"GET">>, <<"POST">>, <<"PUT">>, <<"DELETE">>, <<"HEAD">>, <<"OPTIONS">>]).

-spec minimal_request(binary()) -> binary().
minimal_request(Fields) ->
    <<16#82, 16#86, 16#84, Fields/binary>>.

-spec nest(binary()) -> iodata().
nest(Piece) when byte_size(Piece) =< 8 ->
    binary_to_list(Piece);
nest(Piece) ->
    [[Piece]].

-spec numbered_parent(non_neg_integer(), 0..255) -> binary().
numbered_parent(Size, Seed) ->
    Pattern = list_to_binary([(Seed + I) rem 256 || I <- lists:seq(0, 255)]),
    binary:copy(binary:part(binary:copy(Pattern, Size div 256 + 1), 0, Size)).

-spec offer_gen() -> triq_dom:domain().
offer_gen() ->
    ?LET(
        {Size, Seed, Cuts, Form},
        {int(0, 30000), int(0, 255), list(int(0, 30000)), oneof([binary, flat, nested])},
        begin
            Parent = numbered_parent(Size, Seed),
            {Parent, body_form(Form, Parent, lists:usort([Cut || Cut <- Cuts, Cut < Size]))}
        end
    ).

-spec open_credited_streams(nhttp_h2:conn(), non_neg_integer()) ->
    {nhttp_h2:conn(), [nhttp_lib:stream_id()]}.
open_credited_streams(Conn, Count) ->
    lists:foldl(
        fun(_, {ConnAcc, Ids}) ->
            {ok, StreamId, Conn1} = nhttp_h2:open_stream(ConnAcc),
            Headers = [
                {<<":method">>, <<"POST">>}, {<<":scheme">>, <<"https">>}, {<<":path">>, <<"/">>}
            ],
            {ok, Conn2, _} = nhttp_h2:send_headers(Conn1, StreamId, Headers, nofin),
            {_, _, _, Conn3} = apply_flow_op({stream_credit, 1 bsl 20}, StreamId, {0, 0, 0, Conn2}),
            {Conn3, Ids ++ [StreamId]}
        end,
        {Conn, []},
        lists:seq(1, Count)
    ).

-spec own_size(binary()) -> non_neg_integer().
own_size(Bin) ->
    binary:referenced_byte_size(binary:copy(Bin)).

-spec path_gen() -> triq_dom:domain().
path_gen() ->
    oneof([
        <<"/">>,
        <<"/index.html">>,
        <<"/api/v1">>,
        <<"/users/123">>,
        ?LET(
            Segments,
            non_empty(list(path_segment_gen())),
            begin
                Limited = lists:sublist(Segments, 4),
                iolist_to_binary([<<"/">>, lists:join(<<"/">>, Limited)])
            end
        )
    ]).

-spec path_segment_gen() -> triq_dom:domain().
path_segment_gen() ->
    ?LET(
        Chars,
        non_empty(list(int($a, $z))),
        list_to_binary(lists:sublist(Chars, 10))
    ).

-spec payload_size(iodata()) -> non_neg_integer().
payload_size(Frames) ->
    lists:sum([byte_size(Payload) || {_, _, Payload} <- decode_data_frames(Frames)]).

-spec payloads([{nhttp_lib:stream_id(), nhttp_h2:fin(), binary()}]) -> binary().
payloads(Decoded) ->
    iolist_to_binary([Payload || {_, _, Payload} <- Decoded]).

-spec pieces(binary(), [non_neg_integer()]) -> [binary()].
pieces(Parent, Cuts) ->
    Bounds = lists:zip([0 | Cuts], Cuts ++ [byte_size(Parent)]),
    [binary:part(Parent, From, To - From) || {From, To} <- Bounds].

-spec preface_split_opens(binary(), non_neg_integer()) -> boolean().
preface_split_opens(Preface, At) ->
    <<Head:At/binary, Tail/binary>> = Preface,
    SettingsAck = <<0:24, 16#04:8, 16#01:8, 0:32>>,
    case recv_chunks(nhttp_h2:new(server), [Head, Tail], [], []) of
        {ok, [{settings, _}], Conn, SettingsAck} -> answers_ping(Conn);
        _ -> false
    end.

-spec prop_continuation_sequence() -> triq:property().
prop_continuation_sequence() ->
    ?FORALL(
        {ReqHeaders, NumChunks},
        {request_headers_gen(), int(1, 1000)},
        begin
            {ok, HpEnc} = nhttp_hpack:new(),
            {ok, Encoded, _} = nhttp_hpack:encode(ReqHeaders, HpEnc),
            HeaderBlock = iolist_to_binary(Encoded),
            StreamId = 1,
            Frames = split_into_headers_continuation(HeaderBlock, StreamId, NumChunks),
            ServerConn0 = server_with_preface(),
            Data = iolist_to_binary(Frames),
            case nhttp_h2:recv(ServerConn0, Data) of
                {ok, Events, _ServerConn1} ->
                    %% Either a single request event reassembled, or 0 events (more bytes needed).
                    case lists:filter(fun(E) -> element(1, E) =:= request end, Events) of
                        [{request, StreamId, Request, fin}] ->
                            nhttp_props_helpers:request_matches(ReqHeaders, Request);
                        [] ->
                            true;
                        _ ->
                            false
                    end;
                {ok, Events, _ServerConn1, _Out} ->
                    case lists:filter(fun(E) -> element(1, E) =:= request end, Events) of
                        [{request, StreamId, Request, fin}] ->
                            nhttp_props_helpers:request_matches(ReqHeaders, Request);
                        [] ->
                            true;
                        _ ->
                            false
                    end;
                {error, _} ->
                    true
            end
        end
    ).

-spec prop_data_roundtrip() -> triq:property().
prop_data_roundtrip() ->
    ?FORALL(
        Data,
        data_gen(),
        begin
            ClientConn0 = nhttp_h2:new(client),
            {ok, StreamId, ClientConn1} = nhttp_h2:open_stream(ClientConn0),
            Headers = [
                {<<":method">>, <<"POST">>}, {<<":scheme">>, <<"https">>}, {<<":path">>, <<"/">>}
            ],
            {ok, ClientConn2, HeaderFrame} = nhttp_h2:send_headers(
                ClientConn1, StreamId, Headers, nofin
            ),
            {ok, _ClientConn3, DataFrames} = nhttp_h2:send_data(ClientConn2, StreamId, Data, fin),
            ServerConn0 = server_with_preface(),
            HeaderData = iolist_to_binary(HeaderFrame),
            {ok, _, ServerConn1} = nhttp_h2:recv(ServerConn0, HeaderData),
            case nhttp_h2:recv(ServerConn1, iolist_to_binary(DataFrames)) of
                {ok, Events, _} ->
                    data_events_carry(Events, StreamId, Data);
                {ok, Events, _, _} ->
                    data_events_carry(Events, StreamId, Data);
                _ ->
                    false
            end
        end
    ).

-spec prop_flow_control_consumes() -> triq:property().
prop_flow_control_consumes() ->
    ?FORALL(
        DataSize,
        int(1, 1000),
        begin
            Conn0 = nhttp_h2:new(client),
            {ok, StreamId, Conn1} = nhttp_h2:open_stream(Conn0),
            Headers = [{<<":method">>, <<"POST">>}, {<<":path">>, <<"/">>}],
            {ok, Conn2, _} = nhttp_h2:send_headers(Conn1, StreamId, Headers, nofin),
            Data = binary:copy(<<0>>, DataSize),
            case nhttp_h2:send_data(Conn2, StreamId, Data, fin) of
                {ok, _Conn3, Frame} ->
                    iolist_size(Frame) > 0;
                {error, _} ->
                    true
            end
        end
    ).

-spec prop_flow_control_window() -> triq:property().
prop_flow_control_window() ->
    ?FORALL(
        Increment,
        int(1, 1000000),
        begin
            Conn0 = client_with_server_preface(),
            {ok, Frame} = nhttp_h2_frame:window_update(Increment),
            case nhttp_h2:recv(Conn0, iolist_to_binary(Frame)) of
                {ok, [{window_update, 0, Increment}], Conn1} ->
                    is_tuple(Conn1);
                {error, {connection_error, flow_control_error, _}} ->
                    Increment + 65535 > 16#7fffffff
            end
        end
    ).

-spec prop_headers_roundtrip() -> triq:property().
prop_headers_roundtrip() ->
    ?FORALL(
        Headers,
        request_headers_gen(),
        begin
            ClientConn0 = nhttp_h2:new(client),
            {ok, StreamId, ClientConn1} = nhttp_h2:open_stream(ClientConn0),
            {ok, _ClientConn2, Frame} = nhttp_h2:send_headers(ClientConn1, StreamId, Headers, fin),

            ServerConn0 = server_with_preface(),
            Data = iolist_to_binary(Frame),
            case nhttp_h2:recv(ServerConn0, Data) of
                {ok, [{request, StreamId, Request, fin}], _ServerConn1} ->
                    nhttp_props_helpers:request_matches(Headers, Request);
                _ ->
                    false
            end
        end
    ).

%% RFC 9113 Sections 4.3, 5.1 and 8.1.1.
-spec prop_malformed_request_resets_only_its_stream() -> triq:property().
prop_malformed_request_resets_only_its_stream() ->
    ?FORALL(
        {Malformed, Before, BadFin, Split, FollowUps},
        {malformed_section_gen(), int(0, 3), oneof([fin, nofin]), bool(), list(follow_up_gen())},
        begin
            BadId = 2 * Before + 1,
            NextId = BadId + 2,
            GoodIds = lists:seq(1, BadId - 2, 2),
            Block = <<Malformed/binary, 16#40, 3, "x-p", 1, "q">>,
            Chunks =
                [request_frame(Id, <<>>) || Id <- GoodIds] ++
                    [malformed_frames(BadId, BadFin, Split, Block)] ++
                    [follow_up_frame(BadId, FollowUp) || FollowUp <- FollowUps] ++
                    [request_frame(NextId, <<16#BE>>)],
            case recv_chunks(server_with_preface(), Chunks, [], []) of
                {ok, Events, _Conn, Out} ->
                    {ok, Frames, _} = nhttp_h2_frame:decode_all(Out),
                    Requests = [{Id, Req} || {request, Id, Req, fin} <- Events],
                    {_, Next} = lists:last(Requests),
                    length(Events) =:= length(Requests) andalso
                        [Id || {Id, _} <- Requests] =:= GoodIds ++ [NextId] andalso
                        nhttp_headers:get(<<"x-p">>, maps:get(headers, Next)) =:= <<"q">> andalso
                        [Rst || {rst_stream, _, _} = Rst <- Frames] =:=
                            [{rst_stream, BadId, protocol_error}];
                {error, _} ->
                    false
            end
        end
    ).

-spec prop_preface_split_reaches_open() -> triq:property().
prop_preface_split_reaches_open() ->
    ?FORALL(
        Settings,
        settings_gen(),
        begin
            {ok, Frame} = nhttp_h2_frame:settings(Settings),
            Preface = <<(literal_magic())/binary, (iolist_to_binary(Frame))/binary>>,
            lists:all(
                fun(At) -> preface_split_opens(Preface, At) end,
                lists:seq(0, byte_size(Preface))
            )
        end
    ).

-spec prop_preface_wrong_octet_is_protocol_error() -> triq:property().
prop_preface_wrong_octet_is_protocol_error() ->
    ?FORALL(
        {Position, Delta},
        {int(0, 23), int(1, 255)},
        begin
            <<Head:Position/binary, Expected, Tail/binary>> = literal_magic(),
            Wrong = <<Head/binary, (Expected bxor Delta), Tail/binary>>,
            Octets = [<<Octet>> || <<Octet>> <= Wrong],
            {Before, [Bad | _]} = lists:split(Position, Octets),
            case recv_chunks(nhttp_h2:new(server), Before, [], []) of
                {ok, [], Conn, <<>>} ->
                    is_protocol_error(nhttp_h2:recv(Conn, Bad)) andalso
                        is_protocol_error(nhttp_h2:recv(nhttp_h2:new(server), Wrong));
                _ ->
                    false
            end
        end
    ).

-spec prop_request_response_roundtrip() -> triq:property().
prop_request_response_roundtrip() ->
    ?FORALL(
        {ReqHeaders, RespHeaders},
        {request_headers_gen(), response_headers_gen()},
        begin
            ClientConn0 = client_with_server_preface(),
            {ok, StreamId, ClientConn1} = nhttp_h2:open_stream(ClientConn0),
            {ok, ClientConn2, ReqFrame} = nhttp_h2:send_headers(
                ClientConn1, StreamId, ReqHeaders, fin
            ),

            ServerConn0 = server_with_preface(),
            ReqData = iolist_to_binary(ReqFrame),
            case nhttp_h2:recv(ServerConn0, ReqData) of
                {ok, [{request, StreamId, Request, fin}], ServerConn1} ->
                    {ok, _ServerConn2, RespFrame} = nhttp_h2:send_headers(
                        ServerConn1, StreamId, RespHeaders, fin
                    ),
                    case nhttp_h2:recv(ClientConn2, iolist_to_binary(RespFrame)) of
                        {ok, [{response, StreamId, Response, fin}], _ClientConn3} ->
                            nhttp_props_helpers:request_matches(ReqHeaders, Request) andalso
                                response_matches(RespHeaders, Response);
                        _ ->
                            false
                    end;
                _ ->
                    false
            end
        end
    ).

-spec prop_send_data_conserves_body() -> triq:property().
prop_send_data_conserves_body() ->
    ?FORALL(
        {{Parent, Body}, ConnCredit, StreamCredit},
        {body_gen(), int(0, 100000), int(0, 100000)},
        begin
            Conn0 = client_with_server_preface(),
            {ok, StreamId, Conn1} = nhttp_h2:open_stream(Conn0),
            Headers = [
                {<<":method">>, <<"POST">>}, {<<":scheme">>, <<"https">>}, {<<":path">>, <<"/">>}
            ],
            {ok, Conn2, _} = nhttp_h2:send_headers(Conn1, StreamId, Headers, nofin),
            {_, _, _, Conn3} = apply_flow_op(
                {connection_credit, ConnCredit + 1}, StreamId, {0, 0, 0, Conn2}
            ),
            {_, _, _, Conn4} = apply_flow_op(
                {stream_credit, StreamCredit + 1}, StreamId, {0, 0, 0, Conn3}
            ),
            Window = min(65536 + ConnCredit, 65536 + StreamCredit),
            Size = byte_size(Parent),
            case nhttp_h2:send_data(Conn4, StreamId, Body, fin) of
                {ok, _, Frames} ->
                    Decoded = decode_data_frames(Frames),
                    Size =< Window andalso
                        length(Decoded) =:= max(1, ceil_div(Size, 16384)) andalso
                        fins(Decoded) =:= lists:duplicate(length(Decoded) - 1, nofin) ++ [fin] andalso
                        payloads(Decoded) =:= Parent andalso
                        shares_parent(Frames, Parent);
                {partial, _, Frames, Rest, fin, 0} ->
                    Decoded = decode_data_frames(Frames),
                    Payloads = payloads(Decoded),
                    Size > Window andalso
                        length(Decoded) =:= ceil_div(Window, 16384) andalso
                        fins(Decoded) =:= lists:duplicate(length(Decoded), nofin) andalso
                        byte_size(Payloads) =:= Window andalso
                        <<Payloads/binary, Rest/binary>> =:= Parent andalso
                        shares_parent(Frames, Parent) andalso
                        remainder_retention(Rest, Parent, Body)
            end
        end
    ).

-spec prop_send_queue_conserves_offers() -> triq:property().
prop_send_queue_conserves_offers() ->
    ?FORALL(
        Ops,
        list(queue_op_gen()),
        begin
            #{conn := Conn, offered := Offered, emitted := Emitted, ids := Ids} =
                flush_queue(run_queue_ops(Ops)),
            nhttp_h2:send_buffer_bytes(Conn) =:= 0 andalso
                nhttp_h2:queued_streams(Conn) =:= 0 andalso
                lists:all(
                    fun(Id) ->
                        iolist_to_binary(lists:reverse(maps:get(Id, Offered))) =:=
                            iolist_to_binary(lists:reverse(maps:get(Id, Emitted)))
                    end,
                    Ids
                )
        end
    ).

-spec prop_send_queue_respects_credit() -> triq:property().
prop_send_queue_respects_credit() ->
    ?FORALL(
        Ops,
        list(queue_op_gen()),
        begin
            #{violations := Violations} = flush_queue(run_queue_ops(Ops)),
            Violations =:= []
        end
    ).

-spec prop_send_queue_round_robin() -> triq:property().
prop_send_queue_round_robin() ->
    ?FORALL(
        {Sizes, Grants},
        {non_empty(list(int(1, 60000))), list(int(1, 70000))},
        begin
            Bodies = lists:sublist(Sizes, 8),
            Conn0 = queued_conn(),
            {Conn1, Ids} = open_credited_streams(Conn0, length(Bodies)),
            Conn2 = exhaust_connection_window(Conn1),
            Conn3 = lists:foldl(
                fun({Id, Size}, Conn) ->
                    {queued, NewConn, [], Size} =
                        nhttp_h2:send_data(Conn, Id, numbered_parent(Size, 0), fin),
                    NewConn
                end,
                Conn2,
                lists:zip(Ids, Bodies)
            ),
            every_pending_stream_gets_a_turn(Conn3, Ids, Grants)
        end
    ).

-spec prop_send_within_credit() -> triq:property().
prop_send_within_credit() ->
    ?FORALL(
        Ops,
        list(flow_op_gen()),
        begin
            Conn0 = client_with_server_preface(),
            {ok, StreamId, Conn1} = nhttp_h2:open_stream(Conn0),
            Headers = [
                {<<":method">>, <<"POST">>}, {<<":scheme">>, <<"https">>}, {<<":path">>, <<"/">>}
            ],
            {ok, Conn2, _} = nhttp_h2:send_headers(Conn1, StreamId, Headers, nofin),
            Initial = 65535,
            {Sent, StreamCredit, ConnCredit, Conn3} = lists:foldl(
                fun(Op, Acc) -> apply_flow_op(Op, StreamId, Acc) end,
                {0, Initial, Initial, Conn2},
                Ops
            ),
            {ok, StreamWindow} = nhttp_h2:stream_send_window(Conn3, StreamId),
            Sent =< StreamCredit andalso
                Sent =< ConnCredit andalso
                StreamWindow =:= StreamCredit - Sent andalso
                nhttp_h2:connection_send_window(Conn3) =:= ConnCredit - Sent
        end
    ).

-spec prop_settings_roundtrip() -> triq:property().
prop_settings_roundtrip() ->
    ?FORALL(
        Settings,
        settings_gen(),
        begin
            Conn0 = nhttp_h2:new(client),
            {ok, Frame} = nhttp_h2_frame:settings(Settings),
            case nhttp_h2:recv(Conn0, iolist_to_binary(Frame)) of
                {ok, [{settings, RecvSettings}], _Conn1, _AckFrame} ->
                    maps:fold(
                        fun(Key, Value, Acc) ->
                            Acc andalso maps:get(Key, RecvSettings, undefined) =:= Value
                        end,
                        true,
                        Settings
                    );
                _ ->
                    false
            end
        end
    ).

-spec prop_settings_update_peer() -> triq:property().
prop_settings_update_peer() ->
    ?FORALL(
        WindowSize,
        int(1, 16#7fffffff),
        begin
            Conn0 = nhttp_h2:new(client),
            Settings = #{initial_window_size => WindowSize},
            {ok, Frame} = nhttp_h2_frame:settings(Settings),
            case nhttp_h2:recv(Conn0, iolist_to_binary(Frame)) of
                {ok, [{settings, RecvSettings}], _Conn1, _} ->
                    maps:get(initial_window_size, RecvSettings) =:= WindowSize;
                _ ->
                    false
            end
        end
    ).

-spec prop_stream_id_increment() -> triq:property().
prop_stream_id_increment() ->
    ?FORALL(
        N,
        int(1, 20),
        begin
            Conn0 = nhttp_h2:new(client),
            {StreamIds, _} = lists:foldl(
                fun(_, {Ids, Conn}) ->
                    {ok, Id, NewConn} = nhttp_h2:open_stream(Conn),
                    {[Id | Ids], NewConn}
                end,
                {[], Conn0},
                lists:seq(1, N)
            ),
            ReversedIds = lists:reverse(StreamIds),
            AllOdd = lists:all(fun(Id) -> Id rem 2 =:= 1 end, ReversedIds),
            ExpectedIds = [2 * I - 1 || I <- lists:seq(1, N)],
            AllOdd andalso ReversedIds =:= ExpectedIds
        end
    ).

-spec prop_stream_state_machine() -> triq:property().
prop_stream_state_machine() ->
    ?FORALL(
        EndStream,
        oneof([fin, nofin]),
        begin
            Conn0 = nhttp_h2:new(client),
            {ok, StreamId, Conn1} = nhttp_h2:open_stream(Conn0),
            Headers = [{<<":method">>, <<"GET">>}, {<<":path">>, <<"/">>}],
            {ok, Conn2, _} = nhttp_h2:send_headers(Conn1, StreamId, Headers, EndStream),
            case EndStream of
                fin ->
                    case nhttp_h2:send_data(Conn2, StreamId, <<"test">>, nofin) of
                        {error, _} -> true;
                        _ -> false
                    end;
                nofin ->
                    case nhttp_h2:send_data(Conn2, StreamId, <<"test">>, nofin) of
                        {ok, _, _} -> true;
                        _ -> false
                    end
            end
        end
    ).

-spec queue_op_gen() -> triq_dom:domain().
queue_op_gen() ->
    oneof([
        {offer, int(1, 4), offer_gen()},
        {stream_credit, int(1, 4), int(1, 100000)},
        {connection_credit, int(1, 100000)}
    ]).

-spec queued_conn() -> nhttp_h2:conn().
queued_conn() ->
    client_with_server_preface(#{
        send_queue => true, max_send_buffer => infinity, max_queued_streams => infinity
    }).

-spec recv_chunks(nhttp_h2:conn(), [binary()], [nhttp_h2:event()], iodata()) ->
    {ok, [nhttp_h2:event()], nhttp_h2:conn(), binary()} | {error, nhttp_h2_frame:decode_error()}.
recv_chunks(Conn, [], Events, Out) ->
    {ok, Events, Conn, iolist_to_binary(Out)};
recv_chunks(Conn0, [Chunk | Chunks], Events, Out) ->
    case nhttp_h2:recv(Conn0, Chunk) of
        {ok, New, Conn1} -> recv_chunks(Conn1, Chunks, Events ++ New, Out);
        {ok, New, Conn1, More} -> recv_chunks(Conn1, Chunks, Events ++ New, [Out, More]);
        {error, _} = Error -> Error
    end.

-spec remainder_retention(binary(), binary(), iodata()) -> boolean().
remainder_retention(Rest, Parent, Body) ->
    RestSize = byte_size(Rest),
    ParentSize = byte_size(Parent),
    Referenced = binary:referenced_byte_size(Rest),
    if
        RestSize =< 64 ->
            Referenced =:= own_size(Rest);
        ParentSize > 4 * RestSize ->
            Referenced =:= own_size(Rest);
        is_binary(Body) ->
            Referenced =:= ParentSize;
        true ->
            Referenced =:= own_size(Rest) orelse Referenced =:= ParentSize
    end.

-spec request_frame(nhttp_lib:stream_id(), binary()) -> binary().
request_frame(StreamId, Fields) ->
    {ok, Frame} = nhttp_h2_frame:headers(StreamId, fin, fin, minimal_request(Fields)),
    iolist_to_binary(Frame).

-spec request_headers_gen() -> triq_dom:domain().
request_headers_gen() ->
    ?LET(
        {Method, Scheme, Path, ExtraHeaders},
        {method_gen(), scheme_gen(), path_gen(), extra_headers_gen()},
        [{<<":method">>, Method}, {<<":scheme">>, Scheme}, {<<":path">>, Path}] ++ ExtraHeaders
    ).

-spec response_headers_gen() -> triq_dom:domain().
response_headers_gen() ->
    ?LET(
        {Status, ExtraHeaders},
        {nhttp_props_helpers:status_gen(), extra_headers_gen()},
        [{<<":status">>, Status}] ++ ExtraHeaders
    ).

-spec response_matches([{binary(), binary()}], nhttp_lib:response()) -> boolean().
response_matches(Headers, Response) ->
    {Status, Filtered} = split_response_pseudos(Headers),
    maps:get(status, Response) =:= binary_to_integer(Status) andalso
        maps:get(headers, Response) =:= Filtered.

-spec scheme_gen() -> triq_dom:domain().
scheme_gen() ->
    oneof([<<"https">>, <<"http">>]).

-spec server_with_preface() -> nhttp_h2:conn().
server_with_preface() ->
    {ok, Settings} = nhttp_h2_frame:settings(#{}),
    {ok, [{settings, #{}}], Conn, _Ack} =
        nhttp_h2:recv(nhttp_h2:new(server), <<
            (literal_magic())/binary, (iolist_to_binary(Settings))/binary
        >>),
    Conn.

-spec setting_gen() -> triq_dom:domain().
setting_gen() ->
    oneof([
        {header_table_size, int(0, 65535)},
        {max_concurrent_streams, int(1, 1000)},
        {initial_window_size, int(1, 16#7fffffff)},
        {max_frame_size, int(16384, 16777215)}
    ]).

-spec settings_gen() -> triq_dom:domain().
settings_gen() ->
    ?LET(
        Settings,
        list(setting_gen()),
        maps:from_list(Settings)
    ).

-spec shares_parent(iodata(), binary()) -> boolean().
shares_parent(Frames, Parent) ->
    lists:all(
        fun(Bin) -> binary:referenced_byte_size(Bin) =:= byte_size(Parent) end,
        [Bin || Bin <- binaries(Frames, []), byte_size(Bin) > 64]
    ).

-spec split_headers_byte_by_byte(binary(), nhttp_lib:stream_id()) -> [iodata()].
split_headers_byte_by_byte(<<>>, StreamId) ->
    [headers_frame(StreamId, fin, fin, <<>>)];
split_headers_byte_by_byte(<<B>>, StreamId) ->
    [headers_frame(StreamId, fin, fin, <<B>>)];
split_headers_byte_by_byte(<<B, Rest/binary>>, StreamId) ->
    First = headers_frame(StreamId, fin, nofin, <<B>>),
    Conts = byte_continuations(Rest, StreamId, []),
    [First | Conts].

-spec split_headers_n_chunks(binary(), nhttp_lib:stream_id(), pos_integer()) -> [iodata()].
split_headers_n_chunks(Block, StreamId, NumChunks) ->
    Size = byte_size(Block),
    ChunkSize = max(1, Size div NumChunks),
    Chunks = chunk_binary(Block, ChunkSize),
    case Chunks of
        [Single] ->
            [headers_frame(StreamId, fin, fin, Single)];
        [First | Rest] ->
            FirstFrame = headers_frame(StreamId, fin, nofin, First),
            ContFrames = encode_continuations(Rest, StreamId, []),
            [FirstFrame | ContFrames]
    end.

-spec split_into_headers_continuation(binary(), nhttp_lib:stream_id(), pos_integer()) ->
    [iodata()].
split_into_headers_continuation(Block, StreamId, NumChunks) ->
    Size = byte_size(Block),
    case NumChunks >= Size of
        true -> split_headers_byte_by_byte(Block, StreamId);
        false -> split_headers_n_chunks(Block, StreamId, NumChunks)
    end.

-spec split_response_pseudos([{binary(), binary()}]) ->
    {binary(), [{binary(), binary()}]}.
split_response_pseudos(Headers) ->
    split_response_pseudos(Headers, <<"0">>, []).

split_response_pseudos([], Status, Acc) ->
    {Status, lists:reverse(Acc)};
split_response_pseudos([{<<":status">>, V} | T], _, Acc) ->
    split_response_pseudos(T, V, Acc);
split_response_pseudos([H | T], Status, Acc) ->
    split_response_pseudos(T, Status, [H | Acc]).

-spec value_body_gen() -> triq_dom:domain().
value_body_gen() ->
    ?LET(Chars, list(int($a, $z)), list_to_binary(lists:sublist(Chars, 20))).

-type queue_run() :: #{
    conn := nhttp_h2:conn(),
    ids := [nhttp_lib:stream_id()],
    offered := #{nhttp_lib:stream_id() => [binary()]},
    emitted := #{nhttp_lib:stream_id() => [binary()]},
    connection_credit := non_neg_integer(),
    stream_credit := #{nhttp_lib:stream_id() => non_neg_integer()},
    violations := [term()]
}.
-spec apply_queue_op(term(), queue_run()) -> queue_run().
apply_queue_op(
    {offer, Index, {Parent, Body}}, #{conn := Conn, ids := Ids, offered := Offered} = Run
) ->
    StreamId = lists:nth(Index, Ids),
    {NewConn, Frames} =
        case nhttp_h2:send_data(Conn, StreamId, Body, nofin) of
            {ok, C, F} -> {C, F};
            {queued, C, F, _} -> {C, F}
        end,
    Run1 = Run#{
        conn => NewConn, offered => Offered#{StreamId => [Parent | maps:get(StreamId, Offered)]}
    },
    check_run(record_frames(Frames, [], Run1));
apply_queue_op(
    {stream_credit, Index, Increment}, #{conn := Conn, ids := Ids, stream_credit := Credit} = Run
) ->
    StreamId = lists:nth(Index, Ids),
    {ok, Frame} = nhttp_h2_frame:window_update(StreamId, Increment),
    {Events, NewConn, Out} = recv_out(Conn, Frame),
    Run1 = Run#{
        conn => NewConn,
        stream_credit => Credit#{StreamId => maps:get(StreamId, Credit) + Increment}
    },
    check_run(record_frames(Out, Events, Run1));
apply_queue_op({connection_credit, Increment}, #{conn := Conn, connection_credit := Credit} = Run) ->
    {ok, Frame} = nhttp_h2_frame:window_update(Increment),
    {Events, NewConn, Out} = recv_out(Conn, Frame),
    Run1 = Run#{conn => NewConn, connection_credit => Credit + Increment},
    check_run(record_frames(Out, Events, Run1)).

-spec check_run(queue_run()) -> queue_run().
check_run(
    #{
        conn := Conn,
        ids := Ids,
        offered := Offered,
        emitted := Emitted,
        connection_credit := ConnCredit,
        stream_credit := StreamCredit,
        violations := Violations
    } = Run
) ->
    OfferedBytes = fun(Id) -> lists:sum([byte_size(B) || B <- maps:get(Id, Offered)]) end,
    EmittedBytes = fun(Id) -> lists:sum([byte_size(B) || B <- maps:get(Id, Emitted)]) end,
    TotalEmitted = lists:sum([EmittedBytes(Id) || Id <- Ids]),
    TotalOffered = lists:sum([OfferedBytes(Id) || Id <- Ids]),
    ConnWindow = nhttp_h2:connection_send_window(Conn),
    Checks =
        [
            {connection_window, ConnWindow, ConnCredit - TotalEmitted}
         || ConnWindow =/= ConnCredit - TotalEmitted orelse ConnWindow < 0
        ] ++
            [
                {buffered, nhttp_h2:send_buffer_bytes(Conn), TotalOffered - TotalEmitted}
             || nhttp_h2:send_buffer_bytes(Conn) =/= TotalOffered - TotalEmitted
            ] ++
            lists:append([
                begin
                    {ok, Window} = nhttp_h2:stream_send_window(Conn, Id),
                    Expected = maps:get(Id, StreamCredit) - EmittedBytes(Id),
                    Held = nhttp_h2:send_buffer_bytes(Conn, Id),
                    [{stream_window, Id, Window, Expected} || Window =/= Expected orelse Window < 0] ++
                        [
                            {stream_buffered, Id, Held, OfferedBytes(Id) - EmittedBytes(Id)}
                         || Held =/= OfferedBytes(Id) - EmittedBytes(Id)
                        ]
                end
             || Id <- Ids
            ]),
    Run#{violations => Checks ++ Violations}.

-spec flush_queue(queue_run()) -> queue_run().
flush_queue(#{ids := Ids, offered := Offered} = Run0) ->
    Total = lists:sum([byte_size(B) || Id <- Ids, B <- maps:get(Id, Offered)]) + 1,
    Run1 = lists:foldl(
        fun(Index, Run) -> apply_queue_op({stream_credit, Index, Total}, Run) end,
        Run0,
        lists:seq(1, length(Ids))
    ),
    apply_queue_op({connection_credit, Total}, Run1).

-spec record_frames(iodata(), [nhttp_h2:event()], queue_run()) -> queue_run().
record_frames(Frames, Events, #{emitted := Emitted, violations := Violations} = Run) ->
    Decoded = decode_data_frames(Frames),
    NewEmitted = lists:foldl(
        fun({Id, _, Payload}, Acc) -> Acc#{Id => [Payload | maps:get(Id, Acc)]} end,
        Emitted,
        Decoded
    ),
    Oversize = [byte_size(P) || {_, _, P} <- Decoded, byte_size(P) > 16384],
    Fins = [Id || {Id, fin, _} <- Decoded],
    PerStream = lists:sort([
        {Id, lists:sum([byte_size(P) || {I, _, P} <- Decoded, I =:= Id])}
     || Id <- lists:usort([Id || {Id, _, _} <- Decoded])
    ]),
    DataSent = lists:sort([{Id, Bytes} || {data_sent, Id, Bytes, _} <- Events]),
    EventMismatch =
        case Events =:= [] orelse PerStream =:= DataSent of
            true -> [];
            false -> [{data_sent_mismatch, PerStream, DataSent}]
        end,
    Run#{
        emitted => NewEmitted,
        violations => [{oversize, S} || S <- Oversize] ++ [{fin, F} || F <- Fins] ++ EventMismatch ++
            Violations
    }.

-spec recv_out(nhttp_h2:conn(), iodata()) -> {[nhttp_h2:event()], nhttp_h2:conn(), iodata()}.
recv_out(Conn, Frame) ->
    case nhttp_h2:recv(Conn, iolist_to_binary(Frame)) of
        {ok, Events, NewConn} -> {Events, NewConn, []};
        {ok, Events, NewConn, Out} -> {Events, NewConn, Out}
    end.

-spec run_queue_ops([term()]) -> queue_run().
run_queue_ops(Ops) ->
    Conn0 = queued_conn(),
    {Conn1, Ids} = lists:foldl(
        fun(_, {ConnAcc, Acc}) ->
            {ok, StreamId, ConnA} = nhttp_h2:open_stream(ConnAcc),
            Headers = [
                {<<":method">>, <<"POST">>}, {<<":scheme">>, <<"https">>}, {<<":path">>, <<"/">>}
            ],
            {ok, ConnB, _} = nhttp_h2:send_headers(ConnA, StreamId, Headers, nofin),
            {ConnB, Acc ++ [StreamId]}
        end,
        {Conn0, []},
        lists:seq(1, 4)
    ),
    Empty = maps:from_list([{Id, []} || Id <- Ids]),
    Run0 = #{
        conn => Conn1,
        ids => Ids,
        offered => Empty,
        emitted => Empty,
        connection_credit => 65535,
        stream_credit => maps:from_list([{Id, 65535} || Id <- Ids]),
        violations => []
    },
    lists:foldl(fun apply_queue_op/2, Run0, Ops).
