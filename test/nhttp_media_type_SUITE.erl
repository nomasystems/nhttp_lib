%%%-----------------------------------------------------------------------------
-module(nhttp_media_type_SUITE).

-moduledoc """
Tests for `nhttp_media_type`, the media type grammar of RFC 9110 Section
8.3.1 with the parameters of Section 5.6.6, and the `Content-Type` lookup.
""".

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-compile([export_all, nowarn_export_all]).

%%%-----------------------------------------------------------------------------
%% CT CALLBACKS
%%%-----------------------------------------------------------------------------
all() ->
    [
        {group, parse},
        {group, marked},
        {group, content_type}
    ].

groups() ->
    [
        {parse, [parallel], [
            plain_type,
            token_parameter,
            quoted_parameter,
            quoted_pair_escapes,
            quoted_obs_text,
            empty_parameter,
            ows_around_semicolon,
            names_fold_case_values_keep_it,
            repeated_parameter_keeps_both,
            missing_equals,
            empty_parameter_value,
            bad_token,
            missing_subtype,
            missing_slash,
            whitespace_around_slash,
            trailing_whitespace_without_semicolon,
            unterminated_quoted_string,
            control_octet_in_quoted_string,
            whitespace_around_equals,
            brace_is_not_a_token_octet,
            comment_is_refused,
            quoted_value_then_parameter,
            quoted_pair_htab
        ]},
        {marked, [parallel], [
            marked_quoted_pair,
            marked_plain_values,
            marked_agrees_with_parse
        ]},
        {content_type, [parallel], [
            content_type_present,
            content_type_absent,
            content_type_repeated,
            content_type_repeated_split_quoted_string,
            content_type_invalid,
            content_type_name_is_exact
        ]}
    ].

%%%-----------------------------------------------------------------------------
%% PARSE
%%%-----------------------------------------------------------------------------
bad_token(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"te(x)t/plain">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/pl@in">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;ch@rset=x">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=b@c">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/pl", 16#E9, "in">>)).

-doc """
RFC 9110 `tchar` excludes `{` and `}`, which the MIME token of RFC 2045
Section 5.1 allows.
""".
brace_is_not_a_token_octet(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"te{xt/plain">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a{=1">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=b}c">>)).

%% RFC 9110 has no comment in a media type, unlike RFC 2045 Section 5.1.
comment_is_refused(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain (c)">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=1 (c)">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=(c)1">>)).

control_octet_in_quoted_string(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=\"x\ny\"">>)),
    ?assertEqual(
        {error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=\"x", 16#7F, "\"">>)
    ),
    ?assertEqual(
        {error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=\"x\\", 0, "\"">>)
    ).

%% RFC 9110 Section 5.6.6: `parameters = *( OWS ";" OWS [ parameter ] )`.
empty_parameter(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"charset">>, <<"x">>}])},
        nhttp_media_type:parse(<<"text/plain;;charset=x">>)
    ),
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [])}, nhttp_media_type:parse(<<"text/plain;">>)
    ),
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [])}, nhttp_media_type:parse(<<"text/plain ; ">>)
    ).

empty_parameter_value(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;charset=">>)),
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"charset">>, <<>>}])},
        nhttp_media_type:parse(<<"text/plain;charset=\"\"">>)
    ).

missing_equals(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;charset">>)).

missing_slash(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text;a=1">>)).

missing_subtype(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/;a=1">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"/plain">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<>>)).

-doc """
RFC 9110 Section 8.3.1: type, subtype and parameter names are
case-insensitive. Values keep their case.
""".
names_fold_case_values_keep_it(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"html">>, [{<<"charset">>, <<"UTF-8">>}])},
        nhttp_media_type:parse(<<"Text/HTML; Charset=UTF-8">>)
    ).

ows_around_semicolon(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"a">>, <<"1">>}, {<<"b">>, <<"2">>}])},
        nhttp_media_type:parse(<<"text/plain \t; a=1\t;\t b=2">>)
    ).

plain_type(_Config) ->
    ?assertEqual({ok, mt(<<"text">>, <<"html">>, [])}, nhttp_media_type:parse(<<"text/html">>)).

quoted_obs_text(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"t">>, <<16#E9, $\t, 16#FF>>}])},
        nhttp_media_type:parse(<<"text/plain;t=\"", 16#E9, $\t, $\\, 16#FF, "\"">>)
    ).

-doc """
RFC 9110 Section 5.6.4: the recipient removes the backslash of a
quoted-pair.
""".
quoted_pair_escapes(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"title">>, <<"a\"b\\c d">>}])},
        nhttp_media_type:parse(<<"text/plain;title=\"a\\\"b\\\\c\\ d\"">>)
    ).

quoted_pair_htab(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"t">>, <<"a\tb">>}])},
        nhttp_media_type:parse(<<"text/plain;t=\"a\\\tb\"">>)
    ).

quoted_parameter(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"html">>, [{<<"charset">>, <<"utf-8">>}])},
        nhttp_media_type:parse(<<"text/html;charset=\"utf-8\"">>)
    ),
    ?assertEqual(
        {ok, mt(<<"multipart">>, <<"form-data">>, [{<<"boundary">>, <<"a b;c,d">>}])},
        nhttp_media_type:parse(<<"multipart/form-data; boundary=\"a b;c,d\"">>)
    ).

quoted_value_then_parameter(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"a">>, <<"x;y">>}, {<<"b">>, <<"2">>}])},
        nhttp_media_type:parse(<<"text/plain;a=\"x;y\" \t; b=2">>)
    ).

repeated_parameter_keeps_both(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"plain">>, [{<<"a">>, <<"1">>}, {<<"a">>, <<"2">>}])},
        nhttp_media_type:parse(<<"text/plain;a=1;a=2">>)
    ).

token_parameter(_Config) ->
    ?assertEqual(
        {ok, mt(<<"text">>, <<"html">>, [{<<"charset">>, <<"utf-8">>}])},
        nhttp_media_type:parse(<<"text/html;charset=utf-8">>)
    ).

trailing_whitespace_without_semicolon(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain ">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=1 ">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain, text/html">>)).

unterminated_quoted_string(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=\"x">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=\"x\\">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a=\"x\"y">>)).

whitespace_around_equals(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a =1">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/plain;a= 1">>)).

whitespace_around_slash(_Config) ->
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text /plain">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<"text/ plain">>)),
    ?assertEqual({error, invalid_media_type}, nhttp_media_type:parse(<<" text/plain">>)).

%%%-----------------------------------------------------------------------------
%% MARKED
%%%-----------------------------------------------------------------------------
-doc """
`parse_marked/1` reads the grammar of `parse/1`: the same values, the same
errors.
""".
marked_agrees_with_parse(_Config) ->
    lists:foreach(
        fun(Bin) ->
            ?assertEqual(
                nhttp_media_type:parse(Bin), unmark(nhttp_media_type:parse_marked(Bin)), Bin
            )
        end,
        [
            <<"text/html">>,
            <<"text/html;charset=utf-8">>,
            <<"text/plain; a=\"x\\\\y\"; b=c">>,
            <<"a/b;;c=d">>,
            <<"a/b; c=\"d">>,
            <<"a/b; c=\"\\">>,
            <<"a/b c">>,
            <<"a/b; c">>,
            <<"a / b">>,
            <<"a/b; c=\"\t\\\t\"">>,
            <<"a/b; c=\"", 0, "\"">>,
            <<>>
        ]
    ).

marked_plain_values(_Config) ->
    ?assertEqual(
        {ok, #{
            type => <<"text">>,
            subtype => <<"plain">>,
            params => [{<<"charset">>, <<"utf-8">>, plain}, {<<"a">>, <<"b c">>, plain}]
        }},
        nhttp_media_type:parse_marked(<<"Text/plain;Charset=utf-8;a=\"b c\"">>)
    ).

marked_quoted_pair(_Config) ->
    ?assertEqual(
        {ok, #{
            type => <<"multipart">>,
            subtype => <<"form-data">>,
            params => [
                {<<"boundary">>, <<"ab">>, quoted_pair},
                {<<"x">>, <<"y z">>, plain},
                {<<"q">>, <<"\"">>, quoted_pair}
            ]
        }},
        nhttp_media_type:parse_marked(
            <<"multipart/form-data; boundary=\"a\\b\"; x=\"y z\"; q=\"\\\"\"">>
        )
    ).

unmark({ok, #{params := Params} = MediaType}) ->
    {ok, MediaType#{params := [{Name, Value} || {Name, Value, _Mark} <- Params]}};
unmark({error, _} = Error) ->
    Error.

%%%-----------------------------------------------------------------------------
%% CONTENT-TYPE
%%%-----------------------------------------------------------------------------
content_type_absent(_Config) ->
    ?assertEqual({error, missing_content_type}, nhttp_media_type:content_type([])),
    ?assertEqual(
        {error, missing_content_type},
        nhttp_media_type:content_type([{<<"content-length">>, <<"1">>}])
    ).

content_type_invalid(_Config) ->
    ?assertEqual(
        {error, invalid_content_type},
        nhttp_media_type:content_type([{<<"content-type">>, <<"text">>}])
    ),
    ?assertEqual(
        {error, invalid_content_type},
        nhttp_media_type:content_type([{<<"content-type">>, <<>>}])
    ).

%% The codecs give lowercase names, so the lookup is exact.
content_type_name_is_exact(_Config) ->
    ?assertEqual(
        {error, missing_content_type},
        nhttp_media_type:content_type([{<<"Content-Type">>, <<"text/plain">>}])
    ).

content_type_present(_Config) ->
    Headers = [{<<"host">>, <<"a">>}, {<<"content-type">>, <<"application/sql">>}],
    ?assertEqual(
        {ok, mt(<<"application">>, <<"sql">>, [])}, nhttp_media_type:content_type(Headers)
    ).

%% RFC 9110 Section 8.3: Content-Type is a singleton field.
content_type_repeated(_Config) ->
    Headers = [
        {<<"content-type">>, <<"application/sql">>},
        {<<"content-type">>, <<"application/sql">>}
    ],
    ?assertEqual({error, invalid_content_type}, nhttp_media_type:content_type(Headers)).

-doc """
Two lines that a comma join turns into one valid media type still name two
values of a singleton field.
""".
content_type_repeated_split_quoted_string(_Config) ->
    Headers = [
        {<<"content-type">>, <<"text/plain;a=\"x">>},
        {<<"content-type">>, <<"y\"">>}
    ],
    ?assertEqual({error, invalid_content_type}, nhttp_media_type:content_type(Headers)).

%%%-----------------------------------------------------------------------------
%% HELPERS
%%%-----------------------------------------------------------------------------
mt(Type, Subtype, Params) ->
    #{type => Type, subtype => Subtype, params => Params}.
