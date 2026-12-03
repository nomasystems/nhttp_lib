%%%-----------------------------------------------------------------------------
-module(nhttp_multipart_props).

-moduledoc """
Property tests for nhttp_multipart.

Exercised via nhttp_props_SUITE. A local encoder builds each body from its
model, so the decoder is checked against the model and not against itself.
""".

-include_lib("triq/include/triq.hrl").

-type part() :: {nhttp_lib:headers(), binary()}.
-type message() :: {binary(), binary(), [part()], binary()}.

-define(BCHARS, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'()+_,-./:=?").
-define(NAME_CHARS, "abcdefghijklmnopqrstuvwxyz0123456789-_.!#$%&'*+^`|~").
-define(VALUE_CHARS, "abcXYZ019 \t\"\\;=/:,()<>@[]{}?-").

%%%-----------------------------------------------------------------------------
%%% PROPERTIES
%%%-----------------------------------------------------------------------------

%% A body fed in pieces split at random points gives the events of its model.
-spec prop_chunking_invariance() -> triq:property().
prop_chunking_invariance() ->
    ?FORALL(
        {Message, Cuts},
        {message_gen(), list(int())},
        begin
            {Boundary, _, _, _} = Message,
            Wire = wire(Message),
            decode(Boundary, split(Wire, Cuts)) =:= {ok, model(Message)}
        end
    ).

%% One octet at a time gives the events of the model.
-spec prop_one_octet_at_a_time() -> triq:property().
prop_one_octet_at_a_time() ->
    ?FORALL(
        Message,
        message_gen(),
        begin
            {Boundary, _, _, _} = Message,
            Wire = wire(Message),
            decode(Boundary, [<<O>> || <<O>> <= Wire]) =:= {ok, model(Message)}
        end
    ).

%% No input gives an empty body slice.
-spec prop_no_empty_body_event() -> triq:property().
prop_no_empty_body_event() ->
    ?FORALL(
        {Message, Cuts},
        {message_gen(), list(int())},
        begin
            {Boundary, _, _, _} = Message,
            {ok, D0} = nhttp_multipart:decoder(Boundary, #{}),
            case events_per_input(split(wire(Message), Cuts), D0, []) of
                {error, _} -> false;
                PerInput -> not lists:member({body, <<>>}, lists:append(PerInput))
            end
        end
    ).

%%%-----------------------------------------------------------------------------
%%% GENERATORS
%%%-----------------------------------------------------------------------------

-spec message_gen() -> triq_dom:domain().
message_gen() ->
    ?LET(
        Boundary,
        boundary_gen(),
        ?LET(
            {Preamble, Parts, Epilogue},
            {octets_gen(Boundary), list(part_gen(Boundary)), binary()},
            {Boundary, Preamble, Parts, Epilogue}
        )
    ).

-spec boundary_gen() -> triq_dom:domain().
boundary_gen() ->
    ?LET(N, choose(1, 70), ?LET(Cs, vector(N, elements(?BCHARS)), list_to_binary(Cs))).

-spec part_gen(binary()) -> triq_dom:domain().
part_gen(Boundary) ->
    {list(header_gen()), octets_gen(Boundary)}.

-spec header_gen() -> triq_dom:domain().
header_gen() ->
    ?LET(
        {Name, Value},
        {non_empty(list(elements(?NAME_CHARS))), list(elements(?VALUE_CHARS))},
        {list_to_binary(Name), string:trim(list_to_binary(Value), both, " \t")}
    ).

%% Octets that hold prefixes of the delimiter, cut so that the delimiter itself
%% never appears.
-spec octets_gen(binary()) -> triq_dom:domain().
octets_gen(Boundary) ->
    Delimiter = <<"\r\n--", Boundary/binary>>,
    Prefixes = [binary:part(Delimiter, 0, N) || N <- lists:seq(1, byte_size(Delimiter) - 1)],
    Fragment = frequency([
        {3, binary()},
        {3, elements(Prefixes)},
        {1, elements([<<"--", Boundary/binary>>, <<"\r">>, <<"\n">>, <<"-">>])}
    ]),
    ?LET(Fragments, list(Fragment), cut(iolist_to_binary(Fragments), Delimiter)).

%%%-----------------------------------------------------------------------------
%%% MODEL
%%%-----------------------------------------------------------------------------

%% A preamble, when present, ends with a CRLF before the first
%% `dash-boundary` (RFC 2046 Section 5.1.1).
-spec encode(binary(), binary(), [part()], binary()) -> binary().
encode(Boundary, Preamble, Parts, Epilogue) ->
    iolist_to_binary([
        preamble(Preamble),
        "--",
        Boundary,
        [
            ["\r\n", [[N, ": ", V, "\r\n"] || {N, V} <- Headers], "\r\n", Body, "\r\n--", Boundary]
         || {Headers, Body} <- Parts
        ],
        "--\r\n",
        Epilogue
    ]).

%% The events of a message, with each body in one event.
-spec model(message()) -> [nhttp_multipart:event()].
model({_Boundary, _Preamble, Parts, _Epilogue}) ->
    lists:flatmap(
        fun({Headers, Body}) ->
            [{headers, Headers}] ++ [{body, Body} || Body =/= <<>>] ++ [end_of_part]
        end,
        Parts
    ) ++ [done].

-spec wire(message()) -> binary().
wire({Boundary, Preamble, Parts, Epilogue}) ->
    encode(Boundary, Preamble, Parts, Epilogue).

-spec preamble(binary()) -> iodata().
preamble(<<>>) -> [];
preamble(Preamble) -> [Preamble, "\r\n"].

%% The decoder reads a virtual CRLF before a preamble and before a body, so
%% the delimiter is cut in `CRLF` followed by the octets.
-spec cut(binary(), binary()) -> binary().
cut(Octets, <<"\r\n", Dash/binary>> = Delimiter) ->
    <<"\r\n", Cut/binary>> =
        binary:replace(<<"\r\n", Octets/binary>>, Delimiter, <<"\r\nx", Dash/binary>>, [global]),
    Cut.

-spec split(binary(), [integer()]) -> [binary()].
split(Wire, Cuts) ->
    Size = byte_size(Wire),
    Points = lists:usort([abs(C) rem (Size + 1) || C <- Cuts]),
    split(Wire, Points, 0, []).

-spec split(binary(), [non_neg_integer()], non_neg_integer(), [binary()]) -> [binary()].
split(Wire, [], From, Acc) ->
    lists:reverse([binary:part(Wire, From, byte_size(Wire) - From) | Acc]);
split(Wire, [Point | Points], From, Acc) ->
    split(Wire, Points, Point, [binary:part(Wire, From, Point - From) | Acc]).

-spec decode(binary(), [binary()]) -> {ok, [nhttp_multipart:event()]} | {error, term()}.
decode(Boundary, Chunks) ->
    {ok, D0} = nhttp_multipart:decoder(Boundary, #{}),
    case events_per_input(Chunks, D0, []) of
        {error, _} = Error -> Error;
        PerInput -> {ok, collapse(lists:append(PerInput))}
    end.

-spec events_per_input([binary()], nhttp_multipart:decoder(), [[nhttp_multipart:event()]]) ->
    [[nhttp_multipart:event()]] | {error, term()}.
events_per_input([], D, Acc) ->
    case nhttp_multipart:finish(D) of
        ok -> lists:reverse(Acc);
        {error, _} = Error -> Error
    end;
events_per_input([Chunk | Chunks], D, Acc) ->
    case nhttp_multipart:decode(Chunk, D) of
        {ok, Events, D1} -> events_per_input(Chunks, D1, [Events | Acc]);
        {error, _} = Error -> Error
    end.

-spec collapse([nhttp_multipart:event()]) -> [nhttp_multipart:event()].
collapse([{body, A}, {body, B} | Rest]) -> collapse([{body, <<A/binary, B/binary>>} | Rest]);
collapse([Event | Rest]) -> [Event | collapse(Rest)];
collapse([]) -> [].
