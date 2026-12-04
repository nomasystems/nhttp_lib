%%%-----------------------------------------------------------------------------
-module(nhttp_form_data_props).

-moduledoc """
Property tests for nhttp_form_data.

Exercised via nhttp_props_SUITE.
""".

-include_lib("triq/include/triq.hrl").

%%%-----------------------------------------------------------------------------
%%% PROPERTIES
%%%-----------------------------------------------------------------------------

%% RFC 2183 Section 2 with the parameter grammar of RFC 9110 Section 5.6.6:
%% a disposition serialized with any case on its names, any OWS around `;`,
%% empty parameters, and a token or a quoted-string with any quoted-pairs for
%% each value parses to the normal form: lowercase names and the unescaped
%% values.
-spec prop_serialized_parses_to_normal_form() -> triq:property().
prop_serialized_parses_to_normal_form() ->
    ?FORALL(
        {Normal, Wire},
        ?LET(Parts, parts_gen(), {normal(Parts), serialize(Parts)}),
        nhttp_form_data:parse_content_disposition(Wire) =:= {ok, Normal}
    ).

%%%-----------------------------------------------------------------------------
%%% GENERATORS
%%%-----------------------------------------------------------------------------

-spec parts_gen() -> triq_dom:domain().
parts_gen() ->
    {
        nhttp_media_type_props:cased_token_gen(),
        list(nhttp_media_type_props:param_gen()),
        nhttp_media_type_props:trailer_gen()
    }.

%%%-----------------------------------------------------------------------------
%%% MODEL
%%%-----------------------------------------------------------------------------

-type parts() :: {
    nhttp_media_type_props:cased(),
    [nhttp_media_type_props:param()],
    nhttp_media_type_props:trailer()
}.

-spec normal(parts()) -> nhttp_form_data:disposition().
normal({{Type, _}, Params, _Trailer}) ->
    #{type => Type, params => [nhttp_media_type_props:normal_param(P) || P <- Params]}.

-spec serialize(parts()) -> binary().
serialize({{_, Type}, Params, Trailer}) ->
    iolist_to_binary([
        Type,
        [nhttp_media_type_props:serialize_param(P) || P <- Params],
        nhttp_media_type_props:serialize_trailer(Trailer)
    ]).
