%%%-----------------------------------------------------------------------------
-module(nhttp_h3_props).

-moduledoc """
HTTP/3 Connection Property Tests.

These properties are run via nhttp_props_SUITE.
""".

-include_lib("triq/include/triq.hrl").

-define(SPLIT_NUMTESTS, 1000).
-define(SPLIT_HEADER_BOUND, 16).
-define(SPLIT_DATA_MAX, 3000).
-define(SPLIT_UNKNOWN_MAX, 300).
-define(SPLIT_UNITS_MAX, 8).
-define(SPLIT_CUTS_MAX, 12).
-define(GREASE_STEP, 16#1F).
-define(GREASE_BASE, 16#21).

%%%-----------------------------------------------------------------------------
%% ROUNDTRIP PROPERTIES
%%%-----------------------------------------------------------------------------
-spec prop_headers_roundtrip() -> triq:property().
prop_headers_roundtrip() ->
    ?FORALL(
        ExtraHeaders,
        list(custom_header_gen()),
        begin
            Headers = [
                {<<":method">>, <<"GET">>},
                {<<":scheme">>, <<"https">>},
                {<<":path">>, <<"/">>},
                {<<":authority">>, <<"example.com">>}
                | ExtraHeaders
            ],
            {ok, Client} = init_client_with_peer_settings(),
            {ok, Server} = init_server_with_settings(),
            {ok, _Client1, Actions} = nhttp_h3:send_headers(Client, 4, Headers, fin),
            [{send_fin, 4, HeadersFrame}] = Actions,
            HeadersBin = iolist_to_binary(HeadersFrame),
            case nhttp_h3:recv(Server, 4, HeadersBin, fin) of
                {ok, [{request, 4, Request, fin}], _, _} ->
                    nhttp_props_helpers:request_matches(Headers, Request);
                _ ->
                    false
            end
        end
    ).

-spec prop_request_stream_no_crash() -> triq:property().
prop_request_stream_no_crash() ->
    ?FORALL(
        Bin,
        binary(),
        begin
            {ok, Server} = init_server_with_settings(),
            _ = (catch nhttp_h3:recv(Server, 0, Bin, nofin)),
            true
        end
    ).

-spec prop_request_stream_split_matches_whole() -> triq:property().
prop_request_stream_split_matches_whole() ->
    triq:numtests(
        ?SPLIT_NUMTESTS,
        ?FORALL(
            {Lead, Units, Trailers, Cuts},
            {lead_gen(), units_gen(), trailers_gen(), cuts_gen()},
            begin
                {ok, Server} = init_server_with_settings(),
                HeadersFrame = headers_frame(request_headers()),
                TrailersFrames = [headers_frame(T) || T <- Trailers],
                Wire = iolist_to_binary(
                    [Lead, HeadersFrame, [unit_frame(U) || U <- Units], TrailersFrames]
                ),
                Bound = lists:max([
                    ?SPLIT_HEADER_BOUND,
                    byte_size(HeadersFrame)
                    | [byte_size(F) || F <- TrailersFrames]
                ]),
                {ok, Whole, _, _} = nhttp_h3:recv(Server, 0, Wire, fin),
                Fed = feed(Server, split_at(Wire, Cuts), Bound, []),
                ?WHENFAIL(
                    ct:pal("units ~P~nwhole ~P~nfed ~P", [Units, 8, Whole, 8, Fed, 8]),
                    Fed =/= bound_exceeded andalso project(Whole) =:= project(Fed)
                )
            end
        )
    ).

-spec prop_settings_roundtrip() -> triq:property().
prop_settings_roundtrip() ->
    ?FORALL(
        Settings,
        h3_settings_gen(),
        begin
            {ok, Frame} = nhttp_h3_frame:settings(Settings),
            FrameBin = iolist_to_binary(Frame),
            Client = nhttp_h3:new(client, #{}),
            {ok, Client1, _} = nhttp_h3:init_local_streams(Client, #{
                control => 2, encoder => 6, decoder => 10
            }),
            ControlData = <<0, FrameBin/binary>>,
            case nhttp_h3:recv(Client1, 3, ControlData, nofin) of
                {ok, [{settings, Decoded}], _, _} ->
                    settings_equivalent(Settings, Decoded);
                _ ->
                    false
            end
        end
    ).

-spec prop_uni_stream_no_crash() -> triq:property().
prop_uni_stream_no_crash() ->
    ?FORALL(
        Bin,
        binary(),
        begin
            Client = nhttp_h3:new(client, #{}),
            {ok, Client1, _} = nhttp_h3:init_local_streams(Client, #{
                control => 2, encoder => 6, decoder => 10
            }),
            _ = (catch nhttp_h3:recv(Client1, 3, Bin, nofin)),
            true
        end
    ).

%%%-----------------------------------------------------------------------------
%% GENERATORS
%%%-----------------------------------------------------------------------------
-spec custom_header_gen() -> triq:gen({binary(), binary()}).
custom_header_gen() ->
    ?LET(
        {Name, Value},
        {header_name_gen(), header_value_gen()},
        {Name, Value}
    ).

-spec h3_setting_gen() -> triq_dom:domain().
h3_setting_gen() ->
    oneof([
        ?LET(V, int(0, 16383), {qpack_max_table_capacity, V}),
        ?LET(V, int(0, 100), {qpack_blocked_streams, V}),
        ?LET(V, int(0, 1073741823), {max_field_section_size, V}),
        {enable_connect_protocol, bool()}
    ]).

-spec h3_settings_gen() -> triq_dom:domain().
h3_settings_gen() ->
    ?LET(
        SettingsList,
        list(h3_setting_gen()),
        maps:from_list(SettingsList)
    ).

-spec header_name_gen() -> triq:gen(binary()).
header_name_gen() ->
    ?LET(
        Chars,
        non_empty(list(oneof(lists:seq($a, $z) ++ lists:seq($0, $9) ++ [$-]))),
        list_to_binary([<<"x-">>, Chars])
    ).

-doc """
RFC 9110 Section 5.5: `field-content' neither starts nor ends with SP or
HTAB. RFC 9114 Section 4.1.2 makes a value that does malformed, so the
roundtrip generator must not draw one.
""".
-spec header_value_gen() -> triq:gen(binary()).
header_value_gen() ->
    ?LET(
        {First, Rest},
        {oneof(lists:seq(33, 126)), list(oneof(lists:seq(32, 126)))},
        string:trim(list_to_binary([First | Rest]), trailing, [$\s])
    ).

-type unit() :: {data, binary()} | {unknown, non_neg_integer(), binary()}.
-spec cuts_gen() -> triq_dom:domain().
cuts_gen() ->
    ?LET(N, int(0, ?SPLIT_CUTS_MAX), vector(N, int(0, 1 bsl 30))).

-spec lead_gen() -> triq_dom:domain().
lead_gen() ->
    oneof([<<>>, ?LET(U, unknown_unit_gen(), iolist_to_binary(unit_frame(U)))]).

-spec trailers_gen() -> triq_dom:domain().
trailers_gen() ->
    oneof([[], [[{<<"x-checksum">>, <<"abc">>}]]]).

-spec unit_gen() -> triq_dom:domain().
unit_gen() ->
    frequency([
        {3, ?LET(N, int(0, ?SPLIT_DATA_MAX), ?LET(P, binary(N), {data, P}))},
        {1, unknown_unit_gen()}
    ]).

-spec units_gen() -> triq_dom:domain().
units_gen() ->
    ?LET(N, int(0, ?SPLIT_UNITS_MAX), vector(N, unit_gen())).

-spec unknown_unit_gen() -> triq_dom:domain().
unknown_unit_gen() ->
    ?LET(
        {K, N},
        {int(0, 1000), int(0, ?SPLIT_UNKNOWN_MAX)},
        ?LET(P, binary(N), {unknown, ?GREASE_STEP * K + ?GREASE_BASE, P})
    ).

%%%-----------------------------------------------------------------------------
%% HELPERS
%%%-----------------------------------------------------------------------------
-spec feed(nhttp_h3:conn(), [binary(), ...], pos_integer(), [nhttp_h3:event()]) ->
    [nhttp_h3:event()] | bound_exceeded | {error, nhttp_h3:h3_error()}.
feed(Conn, [Piece | Rest], Bound, Acc) ->
    Fin =
        case Rest of
            [] -> fin;
            _ -> nofin
        end,
    case nhttp_h3:recv(Conn, 0, Piece, Fin) of
        {ok, Events, Next, _} ->
            Acc1 = lists:reverse(Events, Acc),
            case {nhttp_h3:buffered(Next, 0) =< Bound, Rest} of
                {false, _} -> bound_exceeded;
                {true, []} -> lists:reverse(Acc1);
                {true, _} -> feed(Next, Rest, Bound, Acc1)
            end;
        {error, _} = Error ->
            Error
    end.

-spec headers_frame(nhttp_lib:headers()) -> binary().
headers_frame(Headers) ->
    {ok, Enc} = nhttp_qpack:new_encoder(#{max_table_capacity => 0, max_blocked_streams => 0}),
    {ok, _, _, FieldSection} = nhttp_qpack:encode_field_section(Enc, 0, Headers),
    {ok, Frame} = nhttp_h3_frame:headers(FieldSection),
    iolist_to_binary(Frame).

-spec init_client_with_peer_settings() -> {ok, nhttp_h3:conn()}.
init_client_with_peer_settings() ->
    Client = nhttp_h3:new(client, #{}),
    {ok, Client1, _} = nhttp_h3:init_local_streams(Client, #{
        control => 2, encoder => 6, decoder => 10
    }),
    {ok, SettingsFrame} = nhttp_h3_frame:settings(#{}),
    SettingsBin = iolist_to_binary(SettingsFrame),
    {ok, _, Client2, _} = nhttp_h3:recv(Client1, 3, <<0, SettingsBin/binary>>, nofin),
    {ok, [], Client3, _} = nhttp_h3:recv(Client2, 7, <<2>>, nofin),
    {ok, [], Client4, _} = nhttp_h3:recv(Client3, 11, <<3>>, nofin),
    {ok, Client4}.

-spec init_server_with_settings() -> {ok, nhttp_h3:conn()}.
init_server_with_settings() ->
    Server = nhttp_h3:new(server, #{}),
    {ok, Server1, _} = nhttp_h3:init_local_streams(Server, #{
        control => 3, encoder => 7, decoder => 11
    }),
    {ok, SettingsFrame} = nhttp_h3_frame:settings(#{}),
    SettingsBin = iolist_to_binary(SettingsFrame),
    {ok, _, Server2, _} = nhttp_h3:recv(Server1, 2, <<0, SettingsBin/binary>>, nofin),
    {ok, [], Server3, _} = nhttp_h3:recv(Server2, 6, <<2>>, nofin),
    {ok, [], Server4, _} = nhttp_h3:recv(Server3, 10, <<3>>, nofin),
    {ok, Server4}.

-spec project([nhttp_h3:event()] | {error, nhttp_h3:h3_error()}) ->
    {[nhttp_h3:event()], binary(), non_neg_integer()} | {error, nhttp_h3:h3_error()}.
project({error, _} = Error) ->
    Error;
project(Events) ->
    {
        [E || E <- Events, element(1, E) =/= data],
        iolist_to_binary([D || {data, _, D, _} <- Events]),
        length([fin || {data, _, _, fin} <- Events])
    }.

-spec request_headers() -> nhttp_lib:headers().
request_headers() ->
    [
        {<<":method">>, <<"POST">>},
        {<<":scheme">>, <<"https">>},
        {<<":path">>, <<"/upload">>},
        {<<":authority">>, <<"example.com">>}
    ].

-spec settings_equivalent(
    nhttp_h3_frame:h3_settings(), nhttp_h3_frame:h3_settings()
) -> boolean().
settings_equivalent(Original, Decoded) ->
    maps:fold(
        fun
            (max_field_section_size, infinity, Acc) ->
                Acc andalso not maps:is_key(max_field_section_size, Decoded);
            (Key, Value, Acc) ->
                Acc andalso maps:get(Key, Decoded, undefined) =:= Value
        end,
        true,
        Original
    ).

-spec split_at(binary(), [non_neg_integer()]) -> [binary(), ...].
split_at(Wire, Cuts) ->
    Size = byte_size(Wire),
    Points = lists:usort([C rem Size || C <- Cuts, Size > 0, C rem Size > 0]),
    split_points(Wire, 0, Points).

-spec split_points(binary(), non_neg_integer(), [pos_integer()]) -> [binary(), ...].
split_points(Wire, From, []) ->
    [binary:part(Wire, From, byte_size(Wire) - From)];
split_points(Wire, From, [Point | Rest]) ->
    [binary:part(Wire, From, Point - From) | split_points(Wire, Point, Rest)].

-spec unit_frame(unit()) -> iodata().
unit_frame({data, Payload}) ->
    {ok, Frame} = nhttp_h3_frame:data(Payload),
    Frame;
unit_frame({unknown, Type, Payload}) ->
    [nquic_varint:encode(Type), nquic_varint:encode(byte_size(Payload)), Payload].
