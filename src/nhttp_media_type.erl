-module(nhttp_media_type).

-moduledoc """
Media type parser (RFC 9110 Section 8.3.1) and the `Content-Type` lookup.

`parse/1` reads `media-type = type "/" subtype parameters`, with the
parameters of RFC 9110 Section 5.6.6. A parameter value is a token or a
quoted-string (RFC 9110 Section 5.6.4), and the parser removes the
backslash of each quoted-pair. An empty parameter, as in
`text/plain;;charset=x`, is valid grammar and adds nothing to the result.

The type, the subtype and the parameter names are case-insensitive (RFC
9110 Section 8.3.1), so the result holds them in lowercase. Parameter
values keep their case. A repeated parameter name keeps every value, in
the order of the field.

The parser follows the grammar exactly. It accepts no whitespace around
`/` or `=`, and no whitespace at the start or the end of the value other
than the OWS around a `;`.
""".

%%%-----------------------------------------------------------------------------
%% API - PARSING
%%%-----------------------------------------------------------------------------
-export([
    content_type/1,
    parse/1
]).

%%%-----------------------------------------------------------------------------
%% API - SHARED PARSERS
%%%-----------------------------------------------------------------------------
-export([parse_marked/1, parse_token_parameters/1]).

%%%-----------------------------------------------------------------------------
%% TYPE EXPORTS
%%%-----------------------------------------------------------------------------
-export_type([
    content_type_error/0,
    mark/0,
    marked_media_type/0,
    media_type/0
]).

%%%-----------------------------------------------------------------------------
%% TYPES
%%%-----------------------------------------------------------------------------
-type media_type() :: #{
    type := binary(),
    subtype := binary(),
    params := [{binary(), binary()}]
}.

-type content_type_error() :: missing_content_type | invalid_content_type.

-doc "`quoted_pair` marks a parameter value whose quoted-string held one.".
-type mark() :: plain | quoted_pair.

-doc "A `t:media_type/0` with a `t:mark/0` on each parameter.".
-type marked_media_type() :: #{
    type := binary(),
    subtype := binary(),
    params := [{binary(), binary(), mark()}]
}.

%%%-----------------------------------------------------------------------------
%% PARSING
%%%-----------------------------------------------------------------------------
-doc """
Parse the `content-type` field of `Headers`.

The lookup is exact on the lowercase name, the form that every codec of
this library gives. Content-Type is a singleton field (RFC 9110 Section
8.3), so two or more field lines are `invalid_content_type`, whatever
their values. RFC 10008 Section 2 makes a server fail a QUERY request
for which this function returns an error.
""".
-spec content_type(nhttp_lib:headers()) -> {ok, media_type()} | {error, content_type_error()}.
content_type(Headers) ->
    case [Value || {<<"content-type">>, Value} <- Headers] of
        [] -> {error, missing_content_type};
        [Value] -> content_type_value(parse(Value));
        [_, _ | _] -> {error, invalid_content_type}
    end.

-doc "Parse a media type into its normal form.".
-spec parse(binary()) -> {ok, media_type()} | {error, invalid_media_type}.
parse(Bin) ->
    case media_type(Bin) of
        {ok, Type, Subtype, Params} ->
            {ok, #{type => Type, subtype => Subtype, params => unmark(Params)}};
        error ->
            {error, invalid_media_type}
    end.

%%%-----------------------------------------------------------------------------
%% SHARED PARSERS
%%%-----------------------------------------------------------------------------
-doc false.
-spec parse_marked(binary()) -> {ok, marked_media_type()} | {error, invalid_media_type}.
parse_marked(Bin) ->
    case media_type(Bin) of
        {ok, Type, Subtype, Params} -> {ok, #{type => Type, subtype => Subtype, params => Params}};
        error -> {error, invalid_media_type}
    end.

-doc false.
-spec parse_token_parameters(binary()) ->
    {ok, binary(), [{binary(), binary()}]} | {error, invalid_token_parameters}.
parse_token_parameters(Bin) ->
    case token_parameters(Bin) of
        {ok, Token, Params} -> {ok, Token, unmark(Params)};
        error -> {error, invalid_token_parameters}
    end.

%%%-----------------------------------------------------------------------------
%% INTERNAL FUNCTIONS
%%%-----------------------------------------------------------------------------
-spec content_type_value({ok, media_type()} | {error, invalid_media_type}) ->
    {ok, media_type()} | {error, invalid_content_type}.
content_type_value({ok, MediaType}) -> {ok, MediaType};
content_type_value({error, invalid_media_type}) -> {error, invalid_content_type}.

-spec media_type(binary()) -> {ok, binary(), binary(), [{binary(), binary(), mark()}]} | error.
media_type(Bin) ->
    maybe
        {ok, Type, <<$/, Rest0/binary>>} ?= token(Bin),
        {ok, Subtype, Params} ?= token_parameters(Rest0),
        {ok, nhttp_headers:lower_field_name(Type), Subtype, Params}
    else
        {ok, _Type, _Rest} -> error;
        error -> error
    end.

-spec param(binary(), [{binary(), binary(), mark()}]) ->
    {ok, [{binary(), binary(), mark()}]} | error.
param(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
param(<<$;, _/binary>> = Bin, Acc) ->
    params(Bin, Acc);
param(Bin, Acc) ->
    maybe
        {ok, Name, <<$=, Rest0/binary>>} ?= token(Bin),
        {ok, Value, Mark, Rest1} ?= param_value(Rest0),
        params(Rest1, [{nhttp_headers:lower_field_name(Name), Value, Mark} | Acc])
    else
        {ok, _Name, _Rest} -> error;
        error -> error
    end.

-spec param_value(binary()) -> {ok, binary(), mark(), binary()} | error.
param_value(<<$", Rest/binary>>) ->
    quoted(Rest, <<>>, plain);
param_value(Bin) ->
    case token(Bin) of
        {ok, Token, Rest} -> {ok, Token, plain, Rest};
        error -> error
    end.

-spec params(binary(), [{binary(), binary(), mark()}]) ->
    {ok, [{binary(), binary(), mark()}]} | error.
params(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
params(Bin, Acc) ->
    case skip_ows(Bin) of
        <<$;, Rest/binary>> -> param(skip_ows(Rest), Acc);
        _ -> error
    end.

-spec quoted(binary(), binary(), mark()) -> {ok, binary(), mark(), binary()} | error.
quoted(<<$", Rest/binary>>, Acc, Mark) ->
    {ok, Acc, Mark, Rest};
quoted(<<$\\, C, Rest/binary>>, Acc, _Mark) when C =:= $\t; C >= 16#20, C =/= 16#7F ->
    quoted(Rest, <<Acc/binary, C>>, quoted_pair);
quoted(<<$\\, _/binary>>, _Acc, _Mark) ->
    error;
quoted(<<C, Rest/binary>>, Acc, Mark) when C =:= $\t; C >= 16#20, C =/= 16#7F ->
    quoted(Rest, <<Acc/binary, C>>, Mark);
quoted(_Bin, _Acc, _Mark) ->
    error.

-spec skip_ows(binary()) -> binary().
skip_ows(<<$\s, Rest/binary>>) -> skip_ows(Rest);
skip_ows(<<$\t, Rest/binary>>) -> skip_ows(Rest);
skip_ows(Bin) -> Bin.

-spec token(binary()) -> {ok, binary(), binary()} | error.
token(Bin) ->
    token(Bin, binary:match(Bin, nhttp_headers:non_tchar_pattern())).

-spec token(binary(), nomatch | {non_neg_integer(), 1}) -> {ok, binary(), binary()} | error.
token(<<>>, nomatch) ->
    error;
token(Bin, nomatch) ->
    {ok, Bin, <<>>};
token(_Bin, {0, 1}) ->
    error;
token(Bin, {Len, 1}) ->
    <<Token:Len/binary, Rest/binary>> = Bin,
    {ok, Token, Rest}.

-spec token_parameters(binary()) -> {ok, binary(), [{binary(), binary(), mark()}]} | error.
token_parameters(Bin) ->
    maybe
        {ok, Token, Rest} ?= token(Bin),
        {ok, Params} ?= params(Rest, []),
        {ok, nhttp_headers:lower_field_name(Token), Params}
    end.

-spec unmark([{binary(), binary(), mark()}]) -> [{binary(), binary()}].
unmark(Params) ->
    [{Name, Value} || {Name, Value, _Mark} <- Params].
