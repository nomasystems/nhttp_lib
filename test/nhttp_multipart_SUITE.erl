%%%-----------------------------------------------------------------------------
-module(nhttp_multipart_SUITE).

-moduledoc """
Tests for `nhttp_multipart`, the `multipart/*` media types of RFC 2046
Section 5.1.
""".

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-compile([export_all, nowarn_export_all]).

%%%-----------------------------------------------------------------------------
%%% CT CALLBACKS
%%%-----------------------------------------------------------------------------

all() ->
    [
        {group, boundary}
    ].

groups() ->
    [
        {boundary, [parallel], [
            token_boundary,
            quoted_boundary_with_space,
            one_octet_boundary,
            seventy_octet_boundary,
            every_bchar,
            seventy_one_octet_boundary,
            empty_boundary,
            trailing_space,
            non_bchar_octet,
            missing_boundary,
            repeated_boundary,
            not_multipart,
            any_multipart_subtype,
            type_and_name_fold_case
        ]}
    ].

%%%-----------------------------------------------------------------------------
%%% BOUNDARY
%%%-----------------------------------------------------------------------------

token_boundary(_Config) ->
    ?assertEqual(
        {ok, <<"----WebKitFormBoundary7MA4YWxk">>},
        boundary(<<"multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxk">>)
    ).

quoted_boundary_with_space(_Config) ->
    ?assertEqual(
        {ok, <<"gc0p4Jq0M2Yt08j34c0p a">>},
        boundary(<<"multipart/mixed; boundary=\"gc0p4Jq0M2Yt08j34c0p a\"">>)
    ).

one_octet_boundary(_Config) ->
    ?assertEqual({ok, <<"x">>}, boundary(<<"multipart/mixed;boundary=x">>)).

%% RFC 2046 Section 5.1.1: `boundary := 0*69<bchars> bcharsnospace`.
seventy_octet_boundary(_Config) ->
    B = binary:copy(<<"a">>, 70),
    ?assertEqual({ok, B}, boundary(<<"multipart/mixed;boundary=", B/binary>>)).

every_bchar(_Config) ->
    B = <<"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'()+_,-./:=? x">>,
    ?assertEqual(
        {ok, binary:part(B, 0, 70)},
        boundary(<<"multipart/mixed;boundary=\"", (binary:part(B, 0, 70))/binary, "\"">>)
    ),
    ?assertEqual(
        {ok, binary:part(B, 70, 6)},
        boundary(<<"multipart/mixed;boundary=\"", (binary:part(B, 70, 6))/binary, "\"">>)
    ).

seventy_one_octet_boundary(_Config) ->
    B = binary:copy(<<"a">>, 71),
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=", B/binary>>)).

empty_boundary(_Config) ->
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=\"\"">>)).

trailing_space(_Config) ->
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=\"ab \"">>)),
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=\" \"">>)).

%% `!`, `#` and `~` are `tchar` but not `bchars`. `@`, `"`, `\`, HTAB and
%% octets above 0x7E are neither.
non_bchar_octet(_Config) ->
    lists:foreach(
        fun(Value) ->
            ?assertEqual(
                {error, invalid_boundary},
                boundary(<<"multipart/mixed;boundary=", Value/binary>>),
                Value
            )
        end,
        [
            <<"a!b">>,
            <<"a#b">>,
            <<"a~b">>,
            <<"\"a@b\"">>,
            <<"\"a\\\"b\"">>,
            <<"\"a\\\\b\"">>,
            <<"\"a\tb\"">>,
            <<"\"a", 16#E9, "b\"">>
        ]
    ).

missing_boundary(_Config) ->
    ?assertEqual({error, missing_boundary}, boundary(<<"multipart/form-data">>)),
    ?assertEqual({error, missing_boundary}, boundary(<<"multipart/form-data; charset=utf-8">>)).

repeated_boundary(_Config) ->
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=a;boundary=a">>)),
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=a;Boundary=b">>)).

not_multipart(_Config) ->
    ?assertEqual({error, not_multipart}, boundary(<<"text/plain">>)),
    ?assertEqual({error, not_multipart}, boundary(<<"text/plain;boundary=abc">>)),
    ?assertEqual({error, not_multipart}, boundary(<<"application/multipart;boundary=abc">>)).

any_multipart_subtype(_Config) ->
    ?assertEqual({ok, <<"abc">>}, boundary(<<"multipart/mixed; boundary=abc">>)),
    ?assertEqual({ok, <<"abc">>}, boundary(<<"multipart/form-data; boundary=abc">>)),
    ?assertEqual({ok, <<"abc">>}, boundary(<<"multipart/byteranges; boundary=abc">>)).

%% RFC 9110 Section 8.3.1: type, subtype and parameter names are
%% case-insensitive. The boundary keeps its case.
type_and_name_fold_case(_Config) ->
    ?assertEqual({ok, <<"AbC">>}, boundary(<<"MULTIPART/Form-Data; BOUNDARY=AbC">>)).

%%%-----------------------------------------------------------------------------
%%% HELPERS
%%%-----------------------------------------------------------------------------

boundary(ContentType) ->
    {ok, MediaType} = nhttp_media_type:parse(ContentType),
    nhttp_multipart:boundary(MediaType).
