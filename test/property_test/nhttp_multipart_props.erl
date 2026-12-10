%%%-----------------------------------------------------------------------------
-module(nhttp_multipart_props).

-moduledoc """
Property tests for nhttp_multipart.

Exercised via nhttp_props_SUITE. `nhttp_multipart:encode/2` builds each body
from generated parts, and the decoder must give the events of the parts back.
""".

-include_lib("triq/include/triq.hrl").

-type part() :: {nhttp_lib:headers(), binary()}.
-type message() :: {binary(), binary(), [part()], binary()}.

-define(BCHARS, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'()+_,-./:=?").
-define(NAME_CHARS, "abcdefghijklmnopqrstuvwxyz0123456789-_.!#$%&'*+^`|~").
-define(VALUE_CHARS, "abcXYZ019 \t\"\\;=/:,()<>@[]{}?-").
-define(WHATWG_NAME_CHARS, "ab%\"\r\n").
-define(FORM_CONTENT_TYPES, [<<"text/plain">>, <<"application/json">>, <<"image/png">>]).
-define(ROUND_TRIP_TESTS, 1000).
-define(MAX_PARTS, 8).
-define(MAX_HEADERS, 4).
-define(MAX_NAME, 16).
-define(MAX_VALUE, 32).
-define(MAX_FRAGMENTS, 12).
-define(MAX_FRAGMENT, 128).
-define(MAX_CUTS, 16).
-define(MAX_FORM_TEXT, 24).

%%%-----------------------------------------------------------------------------
%% PROPERTIES
%%%-----------------------------------------------------------------------------
-doc """
A boundary from `new_boundary/0` passes `boundary/1` through
`content_type/2`.
""".
-spec prop_boundary_is_valid() -> triq:property().
prop_boundary_is_valid() ->
    ?FORALL(
        _Seed,
        int(),
        begin
            Boundary = nhttp_multipart:new_boundary(),
            {ok, ContentType} = nhttp_multipart:content_type(<<"form-data">>, Boundary),
            byte_size(Boundary) =:= 32 andalso
                nhttp_multipart:boundary(ContentType) =:= {ok, Boundary}
        end
    ).

-doc """
The round trip: generated parts, encoded, fed in pieces split at random
points and decoded, give the same headers and bodies.
""".
-spec prop_chunking_invariance() -> triq:property().
prop_chunking_invariance() ->
    triq:numtests(
        ?ROUND_TRIP_TESTS,
        ?FORALL(
            {Message, Cuts},
            {message_gen(), upto(?MAX_CUTS, int())},
            begin
                {Boundary, _, _, _} = Message,
                Wire = wire(Message),
                decode(Boundary, split(Wire, Cuts)) =:= {ok, model(Message)}
            end
        )
    ).

%% `encoded_size/2` gives the size of the octets of `encode/2`.
-spec prop_encoded_size() -> triq:property().
prop_encoded_size() ->
    triq:numtests(
        ?ROUND_TRIP_TESTS,
        ?FORALL(
            {Boundary, _Preamble, Parts, _Epilogue},
            message_gen(),
            begin
                Sizes = [{Headers, byte_size(Body)} || {Headers, Body} <- Parts],
                nhttp_multipart:encoded_size(Boundary, Sizes) =:=
                    size_of(nhttp_multipart:encode(Boundary, Parts))
            end
        )
    ).

-doc """
The form round trip: parts built with `nhttp_form_data:headers/2`, encoded,
fed in pieces split at random points and decoded, give back the name, the
filename, the content type and the body of each part. Names and filenames
exclude `"`, CR, LF and `\`, the octets that the WHATWG rule and the RFC
receive rule do not carry through.
""".
-spec prop_form_round_trip() -> triq:property().
prop_form_round_trip() ->
    triq:numtests(
        ?ROUND_TRIP_TESTS,
        ?FORALL(
            {Boundary, Forms, Cuts},
            ?LET(
                B,
                boundary_gen(),
                {B, ?LET(N, choose(1, ?MAX_PARTS), vector(N, form_part_gen(B))),
                    upto(?MAX_CUTS, int())}
            ),
            begin
                Parts = [{form_headers(Name, Opts), Body} || {Name, Opts, Body} <- Forms],
                {ok, Wire} = nhttp_multipart:encode(Boundary, Parts),
                {ok, Events} = decode(Boundary, split(iolist_to_binary(Wire), Cuts)),
                form_parts(Events) =:=
                    [{form_info(Name, Opts), Body} || {Name, Opts, Body} <- Forms]
            end
        )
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

-doc """
A name with `"`, CR or LF decodes to its WHATWG form: a lone CR or LF
becomes CRLF, then CR, LF and `"` become `%0D`, `%0A` and `%22`.
""".
-spec prop_whatwg_name() -> triq:property().
prop_whatwg_name() ->
    ?FORALL(
        Name,
        ?LET(Cs, list(elements(?WHATWG_NAME_CHARS)), list_to_binary(Cs)),
        begin
            {ok, Headers} = nhttp_form_data:headers(Name, #{}),
            {ok, Wire} = nhttp_multipart:encode(<<"bnd">>, [{Headers, <<"v">>}]),
            {ok, [{headers, Decoded} | _]} = decode(<<"bnd">>, [iolist_to_binary(Wire)]),
            {ok, #{name := Read}} = nhttp_form_data:part(Decoded),
            Read =:= whatwg(Name)
        end
    ).

%%%-----------------------------------------------------------------------------
%% GENERATORS
%%%-----------------------------------------------------------------------------
-spec boundary_gen() -> triq_dom:domain().
boundary_gen() ->
    ?LET(N, choose(1, 70), ?LET(Cs, vector(N, elements(?BCHARS)), list_to_binary(Cs))).

-spec form_part_gen(binary()) -> triq_dom:domain().
form_part_gen(Boundary) ->
    ?LET(
        {Name, Filename, ContentType, Body},
        {
            form_text_gen(),
            oneof([none, form_text_gen()]),
            oneof([none, elements(?FORM_CONTENT_TYPES)]),
            octets_gen(Boundary)
        },
        {Name, form_opts(Filename, ContentType), Body}
    ).

%% SP, HTAB, and the octets 0x21 to 0xFF without `"`, `\` and `0x7F`.
-spec form_text_gen() -> triq_dom:domain().
form_text_gen() ->
    Octets = [$\t | [C || C <- lists:seq(16#20, 16#FF), C =/= $", C =/= $\\, C =/= 16#7F]],
    ?LET(Cs, upto(?MAX_FORM_TEXT, elements(Octets)), list_to_binary(Cs)).

-spec header_gen() -> triq_dom:domain().
header_gen() ->
    ?LET(
        {Name, Value},
        {
            ?LET(N, choose(1, ?MAX_NAME), vector(N, elements(?NAME_CHARS))),
            upto(?MAX_VALUE, elements(?VALUE_CHARS))
        },
        {list_to_binary(Name), string:trim(list_to_binary(Value), both, " \t")}
    ).

-spec message_gen() -> triq_dom:domain().
message_gen() ->
    ?LET(
        Boundary,
        boundary_gen(),
        ?LET(
            {Preamble, Parts, Epilogue},
            {octets_gen(Boundary), upto(?MAX_PARTS, part_gen(Boundary)), octets_gen()},
            {Boundary, Preamble, Parts, Epilogue}
        )
    ).

-spec octets_gen() -> triq_dom:domain().
octets_gen() ->
    ?LET(N, choose(0, ?MAX_FRAGMENT), binary(N)).

-doc """
Octets that hold prefixes of the delimiter, cut so that neither the delimiter
nor `\n--B` appears.
""".
-spec octets_gen(binary()) -> triq_dom:domain().
octets_gen(Boundary) ->
    Delimiter = <<"\r\n--", Boundary/binary>>,
    Prefixes = [
        binary:part(Delimiter, From, N - From)
     || From <- [0, 1], N <- lists:seq(From + 1, byte_size(Delimiter) - 1)
    ],
    Fragment = frequency([
        {3, octets_gen()},
        {3, elements(Prefixes)},
        {1,
            elements([
                <<"--", Boundary/binary>>, <<"\n--", Boundary/binary>>, <<"\r">>, <<"\n">>, <<"-">>
            ])}
    ]),
    ?LET(Fragments, upto(?MAX_FRAGMENTS, Fragment), cut(iolist_to_binary(Fragments), Delimiter)).

-spec part_gen(binary()) -> triq_dom:domain().
part_gen(Boundary) ->
    {upto(?MAX_HEADERS, header_gen()), octets_gen(Boundary)}.

%% A list of 0 to Max elements, whatever the size of the test.
-spec upto(non_neg_integer(), triq_dom:domain()) -> triq_dom:domain().
upto(Max, Domain) ->
    ?LET(N, choose(0, Max), vector(N, Domain)).

%%%-----------------------------------------------------------------------------
%% MODEL
%%%-----------------------------------------------------------------------------
-spec collapse([nhttp_multipart:event()]) -> [nhttp_multipart:event()].
collapse([{body, A}, {body, B} | Rest]) -> collapse([{body, <<A/binary, B/binary>>} | Rest]);
collapse([Event | Rest]) -> [Event | collapse(Rest)];
collapse([]) -> [].

-doc """
The decoder reads a virtual CRLF before a preamble and before a body, so
`\n--B` is cut in `CRLF` followed by the octets. A match with CR before
it is a delimiter, and one without is `bare_lf`.
""".
-spec cut(binary(), binary()) -> binary().
cut(Octets, <<"\r", LfDelimiter/binary>>) ->
    <<"\n", Dash/binary>> = LfDelimiter,
    <<"\r\n", Cut/binary>> =
        binary:replace(<<"\r\n", Octets/binary>>, LfDelimiter, <<"\nx", Dash/binary>>, [global]),
    Cut.

-spec decode(binary(), [binary()]) -> {ok, [nhttp_multipart:event()]} | {error, term()}.
decode(Boundary, Chunks) ->
    {ok, D0} = nhttp_multipart:decoder(Boundary, #{}),
    case events_per_input(Chunks, D0, []) of
        {error, _} = Error -> Error;
        PerInput -> {ok, collapse(lists:append(PerInput))}
    end.

-spec encoded(binary(), [part()]) -> iodata().
encoded(Boundary, []) ->
    [<<"--">>, Boundary, <<"--\r\n">>];
encoded(Boundary, Parts) ->
    {ok, Encoded} = nhttp_multipart:encode(Boundary, Parts),
    Encoded.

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

-spec form_headers(binary(), nhttp_form_data:form_opts()) -> nhttp_lib:headers().
form_headers(Name, Opts) ->
    {ok, Headers} = nhttp_form_data:headers(Name, Opts),
    Headers.

-doc """
RFC 7578 Section 4.4: `text/plain` for a field without a type, and
`application/octet-stream` for a file without one.
""".
-spec form_info(binary(), nhttp_form_data:form_opts()) -> nhttp_form_data:part_info().
form_info(Name, #{filename := Filename} = Opts) ->
    #{
        name => Name,
        filename => Filename,
        content_type => maps:get(content_type, Opts, <<"application/octet-stream">>)
    };
form_info(Name, Opts) ->
    #{name => Name, content_type => maps:get(content_type, Opts, <<"text/plain">>)}.

-spec form_opts(none | binary(), none | binary()) -> nhttp_form_data:form_opts().
form_opts(Filename, ContentType) ->
    maps:filter(fun(_, V) -> V =/= none end, #{filename => Filename, content_type => ContentType}).

-spec form_parts([nhttp_multipart:event()]) -> [{nhttp_form_data:part_info(), binary()}].
form_parts([{headers, Headers}, {body, Body}, end_of_part | Rest]) ->
    {ok, Info} = nhttp_form_data:part(Headers),
    [{Info, Body} | form_parts(Rest)];
form_parts([{headers, Headers}, end_of_part | Rest]) ->
    {ok, Info} = nhttp_form_data:part(Headers),
    [{Info, <<>>} | form_parts(Rest)];
form_parts([done]) ->
    [].

%% The events of a message, with each body in one event.
-spec model(message()) -> [nhttp_multipart:event()].
model({_Boundary, _Preamble, Parts, _Epilogue}) ->
    lists:flatmap(
        fun({Headers, Body}) ->
            [{headers, Headers}] ++ [{body, Body} || Body =/= <<>>] ++ [end_of_part]
        end,
        Parts
    ) ++ [done].

-doc """
A preamble, when present, ends with a CRLF before the first
`dash-boundary` (RFC 2046 Section 5.1.1).
""".
-spec preamble(binary()) -> iodata().
preamble(<<>>) -> [];
preamble(Preamble) -> [Preamble, "\r\n"].

-spec size_of({ok, iodata()} | {error, nhttp_multipart:encode_error()}) ->
    {ok, non_neg_integer()} | {error, nhttp_multipart:encode_error()}.
size_of({ok, Wire}) -> {ok, iolist_size(Wire)};
size_of({error, _} = Error) -> Error.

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

%% An independent model of WHATWG HTML 4.10.22.8 for a name.
-spec whatwg(binary()) -> binary().
whatwg(Name) ->
    Lf = binary:replace(binary:replace(Name, <<"\r\n">>, <<"\n">>, [global]), <<"\r">>, <<"\n">>, [
        global
    ]),
    Escaped = binary:replace(Lf, <<"\n">>, <<"%0D%0A">>, [global]),
    binary:replace(Escaped, <<"\"">>, <<"%22">>, [global]).

%% `encode/2` refuses zero parts, so a body with zero parts is written by hand.
-spec wire(message()) -> binary().
wire({Boundary, Preamble, Parts, Epilogue}) ->
    iolist_to_binary([preamble(Preamble), encoded(Boundary, Parts), Epilogue]).
