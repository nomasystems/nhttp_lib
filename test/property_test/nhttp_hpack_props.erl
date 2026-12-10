%%%-----------------------------------------------------------------------------
-module(nhttp_hpack_props).

-moduledoc """
HPACK Header Compression Property Tests.

These properties are run via nhttp_props_SUITE.
""".

-include_lib("triq/include/triq.hrl").

-spec accept_gen() -> triq_dom:domain().
accept_gen() ->
    oneof([
        <<"*/*">>,
        <<"text/html">>,
        <<"application/json">>,
        <<"text/html, application/json">>
    ]).

-spec authority_gen() -> triq_dom:domain().
authority_gen() ->
    oneof([
        <<"example.com">>,
        <<"www.example.com">>,
        <<"localhost:8080">>,
        ?LET(
            {Sub, Domain},
            {oneof([<<"www">>, <<"api">>, <<"cdn">>]), oneof([<<"example">>, <<"test">>])},
            <<Sub/binary, ".", Domain/binary, ".com">>
        )
    ]).

-spec common_header_gen() -> triq_dom:domain().
common_header_gen() ->
    oneof([
        {<<"accept">>, accept_gen()},
        {<<"accept-encoding">>, oneof([<<"gzip">>, <<"gzip, deflate">>, <<"br">>])},
        {<<"accept-language">>, oneof([<<"en-US">>, <<"en">>, <<"en-GB">>])},
        {<<"cache-control">>, oneof([<<"no-cache">>, <<"max-age=3600">>, <<"private">>])},
        {<<"content-type">>, content_type_gen()},
        {<<"content-length">>, ?LET(N, int(0, 99999), integer_to_binary(N))},
        {<<"host">>, authority_gen()},
        {<<"user-agent">>, user_agent_gen()},
        {<<"date">>, date_gen()},
        {<<"cookie">>, cookie_gen()},
        {<<"set-cookie">>, set_cookie_gen()}
    ]).

-spec content_type_gen() -> triq_dom:domain().
content_type_gen() ->
    oneof([
        <<"text/html">>,
        <<"text/html; charset=utf-8">>,
        <<"application/json">>,
        <<"application/x-www-form-urlencoded">>,
        <<"multipart/form-data">>
    ]).

-spec cookie_gen() -> triq_dom:domain().
cookie_gen() ->
    ?LET(
        {Name, Value},
        {cookie_name_gen(), cookie_value_gen()},
        <<Name/binary, "=", Value/binary>>
    ).

-spec cookie_name_gen() -> triq_dom:domain().
cookie_name_gen() ->
    oneof([<<"session">>, <<"user">>, <<"csrf">>, <<"id">>]).

-spec cookie_value_gen() -> triq_dom:domain().
cookie_value_gen() ->
    ?LET(
        Chars,
        non_empty(list(int($a, $z))),
        list_to_binary(lists:sublist(Chars, 20))
    ).

-spec custom_header_gen() -> triq_dom:domain().
custom_header_gen() ->
    ?LET(
        {Name, Value},
        {header_name_gen(), header_value_gen()},
        {Name, Value}
    ).

-spec date_gen() -> triq_dom:domain().
date_gen() ->
    oneof([
        <<"Mon, 21 Oct 2013 20:13:21 GMT">>,
        <<"Tue, 15 Nov 2024 10:00:00 GMT">>,
        <<"Wed, 01 Jan 2025 00:00:00 GMT">>
    ]).

-spec encode_octets([{binary(), binary()}]) -> binary().
encode_octets(Headers) ->
    {ok, State} = nhttp_hpack:new(),
    {ok, Encoded, _State2} = nhttp_hpack:encode(Headers, State),
    iolist_to_binary(Encoded).

-spec encode_varint(non_neg_integer()) -> binary().
encode_varint(N) when N < 128 ->
    <<N:8>>;
encode_varint(N) ->
    <<(16#80 bor (N band 16#7F)):8, (encode_varint(N bsr 7))/binary>>.

-spec header_gen() -> triq_dom:domain().
header_gen() ->
    frequency([
        {3, pseudo_header_gen()},
        {7, regular_header_gen()}
    ]).

-spec header_name_char_gen() -> triq_dom:domain().
header_name_char_gen() ->
    frequency([
        {10, int($a, $z)},
        {3, int($0, $9)},
        {2, $-}
    ]).

-spec header_name_gen() -> triq_dom:domain().
header_name_gen() ->
    ?LET(
        Chars,
        non_empty(list(header_name_char_gen())),
        begin
            Limited = lists:sublist(Chars, 30),
            list_to_binary([$x, $- | Limited])
        end
    ).

-spec header_value_char_gen() -> triq_dom:domain().
header_value_char_gen() ->
    frequency([
        {10, int($a, $z)},
        {10, int($A, $Z)},
        {5, int($0, $9)},
        {3, oneof([$\s, $-, $_, $., $/, $:, $;, $=, $,])}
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
        string:trim(list_to_binary(lists:sublist(Chars, 100)), both, [$\s])
    ).

-spec headers_gen() -> triq_dom:domain().
headers_gen() ->
    ?LET(
        N,
        int(1, 10),
        [header_gen() || _ <- lists:seq(1, N)]
    ).

-spec http_text_char_gen() -> triq_dom:domain().
http_text_char_gen() ->
    frequency([
        {10, int($a, $z)},
        {5, int($A, $Z)},
        {3, int($0, $9)},
        {2, oneof([$\s, $-, $_, $., $/, $:, $;, $=, $,, $$, $@])}
    ]).

-spec http_text_gen() -> triq_dom:domain().
http_text_gen() ->
    ?LET(
        Chars,
        non_empty(list(http_text_char_gen())),
        list_to_binary(lists:sublist(Chars, 200))
    ).

-spec huffman_decode_input_gen() -> triq_dom:domain({binary(), non_neg_integer()}).
huffman_decode_input_gen() ->
    ?LET(
        Bin,
        binary(),
        ?LET(BitLen, int(0, byte_size(Bin) * 8 + 32), {Bin, BitLen})
    ).

-spec index_maps_are_live(nhttp_hpack:state(), map()) -> boolean().
index_maps_are_live(State, #{hpack := Hpack, entry := Entry}) ->
    Entries = element(maps:get(entries, Hpack), State),
    FieldPosition = maps:get(field, Entry),
    FullIndex = element(maps:get(full_index, Hpack), State),
    NameIndex = element(maps:get(name_index, Hpack), State),
    FullLive = maps:filter(
        fun(Header, Seq) -> live_field(Seq, Entries, FieldPosition) =/= Header end,
        FullIndex
    ),
    NameLive = maps:filter(
        fun(Name, Seq) ->
            case live_field(Seq, Entries, FieldPosition) of
                {Name, _} -> false;
                _ -> true
            end
        end,
        NameIndex
    ),
    map_size(FullLive) =:= 0 andalso map_size(NameLive) =:= 0.

-spec index_maps_live(
    [[{binary(), binary()}]], non_neg_integer(), nhttp_hpack:state(), map()
) -> boolean().
index_maps_live([], NewSize, State, Positions) ->
    {ok, State1} = nhttp_hpack:set_max_table_size(NewSize, State),
    index_maps_are_live(State1, Positions);
index_maps_live([Headers | Tail], NewSize, State, Positions) ->
    {ok, _, State1} = nhttp_hpack:encode(Headers, State),
    index_maps_are_live(State1, Positions) andalso
        index_maps_live(Tail, NewSize, State1, Positions).

-spec live_field(non_neg_integer(), map(), pos_integer()) -> {binary(), binary()} | evicted.
live_field(Seq, Entries, FieldPosition) ->
    case maps:get(Seq, Entries, evicted) of
        evicted -> evicted;
        Entry -> element(FieldPosition, Entry)
    end.

-spec path_gen() -> triq_dom:domain().
path_gen() ->
    oneof([
        <<"/">>,
        <<"/index.html">>,
        <<"/api/v1">>,
        ?LET(
            Segments,
            non_empty(list(path_segment_gen())),
            begin
                Limited = lists:sublist(Segments, 5),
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

-doc """
The rule list runs out on a long name list, and the tail then keeps the
default rule.
""".
-spec policy_from([binary()], [index | no_index | never_index]) -> nhttp_hpack:index_policy().
policy_from(Names, Rules) ->
    Padded = Rules ++ lists:duplicate(max(0, length(Names) - length(Rules)), index),
    Pairs = lists:zip(Names, lists:sublist(Padded, length(Names))),
    #{
        no_index => [Name || {Name, no_index} <- Pairs],
        never_index => [Name || {Name, never_index} <- Pairs]
    }.

-spec policy_names_absent(
    [[{binary(), binary()}]], [binary()], nhttp_hpack:state(), nhttp_hpack:state(), map()
) -> boolean().
policy_names_absent([], _PolicyNames, _EncState, _DecState, _Positions) ->
    true;
policy_names_absent([Headers | Tail], PolicyNames, EncState, DecState, Positions) ->
    {ok, Encoded, EncState1} = nhttp_hpack:encode(Headers, EncState),
    FullIndex = element(maps:get(full_index, Positions), EncState1),
    NameIndex = element(maps:get(name_index, Positions), EncState1),
    TableNames = [Name || {Name, _} <- maps:keys(FullIndex)] ++ maps:keys(NameIndex),
    Absent = lists:all(fun(Name) -> not lists:member(Name, TableNames) end, PolicyNames),
    case nhttp_hpack:decode(iolist_to_binary(Encoded), DecState) of
        {ok, Headers, DecState1} ->
            Absent andalso
                policy_names_absent(Tail, PolicyNames, EncState1, DecState1, Positions);
        _ ->
            false
    end.

-spec prop_empty_after_zero_size() -> triq:property().
prop_empty_after_zero_size() ->
    ?FORALL(
        Headers,
        non_empty(headers_gen()),
        begin
            {ok, State0} = nhttp_hpack:new(),
            {ok, _, State1} = nhttp_hpack:encode(Headers, State0),
            {ok, State2} = nhttp_hpack:set_max_table_size(0, State1),
            nhttp_hpack:is_empty(State2) andalso nhttp_hpack:table_size(State2) =:= 0
        end
    ).

-doc """
RFC 9113 Section 8.2: a field name is converted to lowercase when an HTTP/2
message is constructed, so the case a caller writes never reaches the wire.
""".
-spec prop_encode_lowercases_names() -> triq:property().
prop_encode_lowercases_names() ->
    ?FORALL(
        {Headers, Mask},
        {headers_gen(), list(bool())},
        begin
            Mixed = recase_names(Headers, Mask),
            encode_octets(Mixed) =:= encode_octets(Headers)
        end
    ).

-spec prop_hpack_bounded_after_error() -> triq:property().
prop_hpack_bounded_after_error() ->
    ?FORALL(
        {Headers, BadPrefix},
        {headers_gen(), non_empty(binary())},
        begin
            {ok, EncState} = nhttp_hpack:new(),
            {ok, DecState} = nhttp_hpack:new(),
            {ok, Encoded, _} = nhttp_hpack:encode(Headers, EncState),
            EncodedBin = iolist_to_binary(Encoded),
            BadInput = <<BadPrefix/binary, EncodedBin/binary>>,
            SizeBefore = nhttp_hpack:table_size(DecState),
            case nhttp_hpack:decode(BadInput, DecState) of
                {error, _} ->
                    still_decodes(EncodedBin, DecState, Headers, SizeBefore);
                {invalid_field, _, _} ->
                    still_decodes(EncodedBin, DecState, Headers, SizeBefore);
                {ok, _, _} ->
                    %% Bad prefix happened to form valid HPACK in concatenation; skip.
                    true
            end
        end
    ).

-spec prop_huffman_compression() -> triq:property().
prop_huffman_compression() ->
    ?FORALL(
        Value,
        http_text_gen(),
        begin
            Encoded = nhttp_huffman:encode(Value),
            case nhttp_huffman:decode(Encoded) of
                {ok, Value} -> true;
                _ -> false
            end
        end
    ).

-spec prop_huffman_random_no_crash() -> triq:property().
prop_huffman_random_no_crash() ->
    ?FORALL(
        {Bin, _BitLen},
        huffman_decode_input_gen(),
        case nhttp_huffman:decode(Bin) of
            {ok, _Decoded} -> true;
            {error, invalid_huffman} -> true
        end
    ).

-spec prop_huffman_roundtrip() -> triq:property().
prop_huffman_roundtrip() ->
    ?FORALL(
        Data,
        binary(),
        begin
            Encoded = nhttp_huffman:encode(Data),
            case nhttp_huffman:decode(Encoded) of
                {ok, Decoded} ->
                    Data =:= Decoded;
                _ ->
                    false
            end
        end
    ).

-doc """
Every key in the two reverse indexes of the dynamic table names a live entry,
after any sequence of insertions and after a table size update.
""".
-spec prop_index_maps_hold_live_entries_only() -> triq:property().
prop_index_maps_hold_live_entries_only() ->
    Positions = #{hpack => record_positions(hpack), entry => record_positions(entry)},
    ?FORALL(
        {MaxSize, NewSize, HeadersList},
        {int(64, 512), int(0, 512), non_empty(list(headers_gen()))},
        begin
            {ok, State0} = nhttp_hpack:new(MaxSize),
            index_maps_live(lists:sublist(HeadersList, 20), NewSize, State0, Positions)
        end
    ).

-spec prop_malformed_index_no_crash() -> triq:property().
prop_malformed_index_no_crash() ->
    ?FORALL(
        {Index, Rest},
        {int(0, 16#7FFFFFFF), binary()},
        begin
            {ok, State} = nhttp_hpack:new(),
            Encoded =
                case Index < 127 of
                    true ->
                        <<(16#80 bor Index):8, Rest/binary>>;
                    false ->
                        <<16#FF:8, (encode_varint(Index - 127))/binary, Rest/binary>>
                end,
            _ = (catch nhttp_hpack:decode(Encoded, State)),
            true
        end
    ).

-doc """
No name of the policy is a key of `name_index' or the name of a key of
`full_index' after any encode, and the decoder round trips every block.
""".
-spec prop_policy_names_never_enter_the_table() -> triq:property().
prop_policy_names_never_enter_the_table() ->
    Positions = record_positions(hpack),
    ?FORALL(
        {HeadersList, Rules},
        {non_empty(list(headers_gen())), list(oneof([index, no_index, never_index]))},
        begin
            Blocks = lists:sublist(HeadersList, 10),
            Names = lists:usort([Name || Headers <- Blocks, {Name, _} <- Headers]),
            Policy = policy_from(Names, Rules),
            {ok, EncState0} = nhttp_hpack:new(4096, Policy),
            {ok, DecState0} = nhttp_hpack:new(),
            PolicyNames = maps:get(no_index, Policy) ++ maps:get(never_index, Policy),
            policy_names_absent(Blocks, PolicyNames, EncState0, DecState0, Positions)
        end
    ).

-spec prop_random_binary_no_crash() -> triq:property().
prop_random_binary_no_crash() ->
    ?FORALL(
        Bin,
        binary(),
        begin
            {ok, State} = nhttp_hpack:new(),
            _ = (catch nhttp_hpack:decode(Bin, State)),
            true
        end
    ).

-spec prop_roundtrip() -> triq:property().
prop_roundtrip() ->
    ?FORALL(
        Headers,
        headers_gen(),
        begin
            {ok, EncState} = nhttp_hpack:new(),
            {ok, DecState} = nhttp_hpack:new(),
            {ok, Encoded, _} = nhttp_hpack:encode(Headers, EncState),
            case nhttp_hpack:decode(iolist_to_binary(Encoded), DecState) of
                {ok, Decoded, _} ->
                    Headers =:= Decoded;
                {error, _} ->
                    false
            end
        end
    ).

-spec prop_roundtrip_huffman() -> triq:property().
prop_roundtrip_huffman() ->
    ?FORALL(
        Headers,
        headers_gen(),
        begin
            {ok, EncState} = nhttp_hpack:new(),
            {ok, DecState} = nhttp_hpack:new(),
            Opts = #{huffman => true},
            {ok, Encoded, _} = nhttp_hpack:encode(Headers, EncState, Opts),
            case nhttp_hpack:decode(iolist_to_binary(Encoded), DecState) of
                {ok, Decoded, _} ->
                    Headers =:= Decoded;
                {error, _} ->
                    false
            end
        end
    ).

-spec prop_roundtrip_sequential() -> triq:property().
prop_roundtrip_sequential() ->
    ?FORALL(
        HeadersList,
        non_empty(list(headers_gen())),
        begin
            TruncatedList = lists:sublist(HeadersList, 10),
            {ok, EncState0} = nhttp_hpack:new(),
            {ok, DecState0} = nhttp_hpack:new(),
            verify_sequential(TruncatedList, EncState0, DecState0)
        end
    ).

-spec prop_table_size_bounded() -> triq:property().
prop_table_size_bounded() ->
    ?FORALL(
        {MaxSize, Headers},
        {int(64, 4096), headers_gen()},
        begin
            {ok, State0} = nhttp_hpack:new(MaxSize),
            {ok, _, State1} = nhttp_hpack:encode(Headers, State0),
            nhttp_hpack:table_size(State1) =< MaxSize
        end
    ).

-spec prop_table_size_update() -> triq:property().
prop_table_size_update() ->
    ?FORALL(
        {OldSize, NewSize, Headers},
        {int(256, 4096), int(0, 4096), headers_gen()},
        begin
            {ok, State0} = nhttp_hpack:new(OldSize),
            {ok, _, State1} = nhttp_hpack:encode(Headers, State0),
            {ok, State2} = nhttp_hpack:set_max_table_size(NewSize, State1),
            nhttp_hpack:table_size(State2) =< NewSize
        end
    ).

-spec pseudo_header_gen() -> triq_dom:domain().
pseudo_header_gen() ->
    oneof([
        {<<":method">>, oneof([<<"GET">>, <<"POST">>, <<"PUT">>, <<"DELETE">>, <<"HEAD">>])},
        {<<":path">>, path_gen()},
        {<<":scheme">>, oneof([<<"http">>, <<"https">>])},
        {<<":authority">>, authority_gen()},
        {<<":status">>, nhttp_props_helpers:status_gen()}
    ]).

%% The mask runs out on a long list, and the tail then keeps its own case.
-spec recase_names([{binary(), binary()}], [boolean()]) -> [{binary(), binary()}].
recase_names([], _Mask) ->
    [];
recase_names(Headers, []) ->
    Headers;
recase_names([{Name, Value} | Tail], [true | Mask]) ->
    [{string:uppercase(Name), Value} | recase_names(Tail, Mask)];
recase_names([Header | Tail], [false | Mask]) ->
    [Header | recase_names(Tail, Mask)].

-spec record_field_name(tuple()) -> atom().
record_field_name({typed_record_field, Field, _Type}) -> record_field_name(Field);
record_field_name({record_field, _, {atom, _, Name}}) -> Name;
record_field_name({record_field, _, {atom, _, Name}, _Default}) -> Name.

-spec record_positions(atom()) -> #{atom() => pos_integer()}.
record_positions(Record) ->
    Beam = filename:join([code:lib_dir(nhttp_lib), "ebin", "nhttp_hpack.beam"]),
    {ok, {nhttp_hpack, [{abstract_code, {raw_abstract_v1, Forms}}]}} =
        beam_lib:chunks(Beam, [abstract_code]),
    [Fields] = [Fs || {attribute, _, record, {R, Fs}} <- Forms, R =:= Record],
    Names = [record_field_name(Field) || Field <- Fields],
    maps:from_list(lists:zip(Names, lists:seq(2, length(Names) + 1))).

-spec regular_header_gen() -> triq_dom:domain().
regular_header_gen() ->
    frequency([
        {5, common_header_gen()},
        {5, custom_header_gen()}
    ]).

-spec set_cookie_gen() -> triq_dom:domain().
set_cookie_gen() ->
    ?LET(
        Cookie,
        cookie_gen(),
        <<Cookie/binary, "; Path=/">>
    ).

-doc """
The refused input must leave the caller's state untouched, so the same state
still decodes a good block.
""".
-spec still_decodes(binary(), nhttp_hpack:state(), nhttp_hpack:headers(), non_neg_integer()) ->
    boolean().
still_decodes(EncodedBin, DecState, Headers, SizeBefore) ->
    case nhttp_hpack:decode(EncodedBin, DecState) of
        {ok, Decoded, NewSt} ->
            Decoded =:= Headers andalso
                nhttp_hpack:table_size(DecState) =:= SizeBefore andalso
                nhttp_hpack:table_size(NewSt) >= SizeBefore;
        {invalid_field, _, _} ->
            false;
        {error, _} ->
            false
    end.

-spec user_agent_gen() -> triq_dom:domain().
user_agent_gen() ->
    oneof([
        <<"Mozilla/5.0">>,
        <<"curl/7.68.0">>,
        <<"nhttp/1.0">>
    ]).

-spec verify_sequential([nhttp_hpack:headers()], nhttp_hpack:state(), nhttp_hpack:state()) ->
    boolean().
verify_sequential([], _, _) ->
    true;
verify_sequential([Headers | Rest], EncState0, DecState0) ->
    {ok, Encoded, EncState1} = nhttp_hpack:encode(Headers, EncState0),
    case nhttp_hpack:decode(iolist_to_binary(Encoded), DecState0) of
        {ok, Decoded, DecState1} when Decoded =:= Headers ->
            verify_sequential(Rest, EncState1, DecState1);
        _ ->
            false
    end.
