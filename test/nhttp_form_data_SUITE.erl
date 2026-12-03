%%%-----------------------------------------------------------------------------
-module(nhttp_form_data_SUITE).

-moduledoc """
Tests for `nhttp_form_data`, the `multipart/form-data` rules of RFC 7578
and the `Content-Disposition` parameters of RFC 2183 Section 2.
""".

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-compile([export_all, nowarn_export_all]).

%%%-----------------------------------------------------------------------------
%%% CT CALLBACKS
%%%-----------------------------------------------------------------------------

all() ->
    [
        {group, content_disposition},
        {group, part}
    ].

groups() ->
    [
        {content_disposition, [parallel], [
            disposition_with_name,
            disposition_with_filename,
            disposition_type_only,
            disposition_folds_case,
            disposition_token_values,
            disposition_quoted_pair,
            disposition_keeps_repeated_parameters,
            disposition_invalid
        ]},
        {part, [parallel], [
            part_name,
            part_filename_and_content_type,
            part_quoted_pair,
            part_whatwg_escapes_stay,
            part_backslash_is_a_quoted_pair,
            part_trailing_backslash_is_refused,
            part_raw_utf8_filename,
            part_filename_star_is_ignored,
            part_filename_star_alone_gives_no_filename,
            part_empty_name,
            part_empty_filename,
            part_repeated_name,
            part_repeated_filename,
            part_repeated_other_parameter,
            part_missing_name,
            part_not_form_data,
            part_missing_content_disposition,
            part_header_name_is_exact,
            part_repeated_content_disposition,
            part_invalid_content_disposition,
            part_default_content_type,
            part_repeated_content_type,
            part_other_headers_are_ignored
        ]}
    ].

%%%-----------------------------------------------------------------------------
%%% CONTENT-DISPOSITION
%%%-----------------------------------------------------------------------------

disposition_with_name(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\"">>)
    ).

disposition_with_filename(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}, {<<"filename">>, <<"f.txt">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\"; filename=\"f.txt\"">>)
    ).

disposition_type_only(_Config) ->
    ?assertEqual(
        {ok, cd(<<"attachment">>, [])},
        nhttp_form_data:parse_content_disposition(<<"attachment">>)
    ).

%% RFC 2183 Section 2: the type and the parameter names are
%% case-insensitive. Values keep their case.
disposition_folds_case(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"A">>}, {<<"filename">>, <<"F.TXT">>}])},
        nhttp_form_data:parse_content_disposition(<<"Form-Data; NAME=\"A\"; FileName=F.TXT">>)
    ).

disposition_token_values(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data;name=a">>)
    ).

%% RFC 822 Section 3.3: `quoted-pair = "\" CHAR`. The parser removes the
%% backslash.
disposition_quoted_pair(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a\"b">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\\\"b\"">>)
    ),
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a\\b">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\\\\b\"">>)
    ).

disposition_keeps_repeated_parameters(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}, {<<"name">>, <<"b">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=a; name=b">>)
    ).

disposition_invalid(_Config) ->
    lists:foreach(
        fun(Value) ->
            ?assertEqual(
                {error, invalid_content_disposition},
                nhttp_form_data:parse_content_disposition(Value),
                Value
            )
        end,
        [
            <<>>,
            <<" form-data">>,
            <<"form-data name=a">>,
            <<"form-data; name">>,
            <<"form-data; name=">>,
            <<"form-data; name=\"a">>,
            <<"form-data; name=\"a\nb\"">>,
            <<"form-data; name =a">>,
            <<"form-data; name= a">>,
            <<"form-data (c); name=a">>,
            <<"form-data; n{ame=a">>,
            <<"form-data/x; name=a">>
        ]
    ).

%%%-----------------------------------------------------------------------------
%%% PART
%%%-----------------------------------------------------------------------------

part_name(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a">>, content_type => <<"text/plain">>}},
        nhttp_form_data:part([{<<"content-disposition">>, <<"form-data; name=\"a\"">>}])
    ).

part_filename_and_content_type(_Config) ->
    Headers = [
        {<<"content-disposition">>, <<"form-data; name=\"file\"; filename=\"f.png\"">>},
        {<<"content-type">>, <<"image/png">>}
    ],
    ?assertEqual(
        {ok, #{name => <<"file">>, filename => <<"f.png">>, content_type => <<"image/png">>}},
        nhttp_form_data:part(Headers)
    ).

part_quoted_pair(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a\"b">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"a\\\"b\"">>)
    ),
    ?assertEqual(
        {ok, #{name => <<"a\\b">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"a\\\\b\"">>)
    ).

%% The WHATWG form submission algorithm writes `"`, CR and LF as `%22`,
%% `%0D` and `%0A`. RFC 7578 has no such escape, so the octets stay.
part_whatwg_escapes_stay(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a%22b">>, filename => <<"x%0Ay">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"a%22b\"; filename=\"x%0Ay\"">>)
    ).

%% A WHATWG sender writes `\` unescaped. The RFC receiver reads it as a
%% quoted-pair.
part_backslash_is_a_quoted_pair(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"f">>, filename => <<"C:dirx.txt">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"f\"; filename=\"C:\\dir\\x.txt\"">>)
    ).

%% A WHATWG sender writes a trailing `\` unescaped. The quoted-pair `\"` then
%% takes the closing DQUOTE, so the value never ends.
part_trailing_backslash_is_refused(_Config) ->
    ?assertEqual({error, invalid_content_disposition}, part(<<"form-data; name=\"a\\\"">>)),
    ?assertEqual(
        {error, invalid_content_disposition},
        part(<<"form-data; name=\"a\\\"; filename=\"x\"">>)
    ).

%% RFC 7578 Section 5.1: a filename can carry raw UTF-8.
part_raw_utf8_filename(_Config) ->
    Filename = <<"caf", 16#C3, 16#A9, ".txt">>,
    ?assertEqual(
        {ok, #{name => <<"f">>, filename => Filename, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"f\"; filename=\"", Filename/binary, "\"">>)
    ).

%% RFC 7578 Section 4.2: `filename*` MUST NOT be used.
part_filename_star_is_ignored(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"f">>, filename => <<"a.txt">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"f\"; filename*=UTF-8''x.txt; filename=\"a.txt\"">>)
    ),
    ?assertEqual(
        {ok, #{name => <<"f">>, filename => <<"a.txt">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''x.txt">>)
    ).

part_filename_star_alone_gives_no_filename(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"f">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"f\"; filename*=UTF-8''x.txt; filename*=UTF-8''y.txt">>)
    ).

part_empty_name(_Config) ->
    ?assertEqual(
        {ok, #{name => <<>>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"\"">>)
    ).

%% A browser sends `filename=""` for a file input with no file.
part_empty_filename(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"f">>, filename => <<>>, content_type => <<"application/octet-stream">>}},
        nhttp_form_data:part([
            {<<"content-disposition">>, <<"form-data; name=\"f\"; filename=\"\"">>},
            {<<"content-type">>, <<"application/octet-stream">>}
        ])
    ).

part_repeated_name(_Config) ->
    ?assertEqual({error, duplicate_parameter}, part(<<"form-data; name=a; name=b">>)),
    ?assertEqual({error, duplicate_parameter}, part(<<"form-data; name=a; Name=a">>)).

part_repeated_filename(_Config) ->
    ?assertEqual(
        {error, duplicate_parameter},
        part(<<"form-data; name=a; filename=x.txt; filename=y.php">>)
    ).

part_repeated_other_parameter(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a">>, content_type => <<"text/plain">>}},
        part(<<"form-data; x=1; name=a; x=2">>)
    ).

part_missing_name(_Config) ->
    ?assertEqual({error, missing_name}, part(<<"form-data">>)),
    ?assertEqual({error, missing_name}, part(<<"form-data; filename=\"f.txt\"">>)).

part_not_form_data(_Config) ->
    ?assertEqual({error, not_form_data}, part(<<"attachment; name=a">>)),
    ?assertEqual({error, not_form_data}, part(<<"inline">>)).

part_missing_content_disposition(_Config) ->
    ?assertEqual({error, missing_content_disposition}, nhttp_form_data:part([])),
    ?assertEqual(
        {error, missing_content_disposition},
        nhttp_form_data:part([{<<"content-type">>, <<"text/plain">>}])
    ).

%% The codecs give lowercase names, so the lookup is exact.
part_header_name_is_exact(_Config) ->
    ?assertEqual(
        {error, missing_content_disposition},
        nhttp_form_data:part([{<<"Content-Disposition">>, <<"form-data; name=a">>}])
    ).

part_repeated_content_disposition(_Config) ->
    Headers = [
        {<<"content-disposition">>, <<"form-data; name=a">>},
        {<<"content-disposition">>, <<"form-data; name=a">>}
    ],
    ?assertEqual({error, invalid_content_disposition}, nhttp_form_data:part(Headers)).

part_invalid_content_disposition(_Config) ->
    ?assertEqual({error, invalid_content_disposition}, part(<<"form-data; name">>)).

%% RFC 7578 Section 4.4: a part without a Content-Type is `text/plain`.
part_default_content_type(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a">>, filename => <<"f">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=a; filename=f">>)
    ).

part_repeated_content_type(_Config) ->
    Headers = [
        {<<"content-disposition">>, <<"form-data; name=a">>},
        {<<"content-type">>, <<"text/plain">>},
        {<<"content-type">>, <<"text/plain">>}
    ],
    ?assertEqual({error, invalid_content_type}, nhttp_form_data:part(Headers)).

%% RFC 7578 Section 4.8: a receiver ignores every other header field.
part_other_headers_are_ignored(_Config) ->
    Headers = [
        {<<"x-other">>, <<"1">>},
        {<<"content-transfer-encoding">>, <<"base64">>},
        {<<"content-disposition">>, <<"form-data; name=a">>},
        {<<"content-type">>, <<"application/json">>}
    ],
    ?assertEqual(
        {ok, #{name => <<"a">>, content_type => <<"application/json">>}},
        nhttp_form_data:part(Headers)
    ).

%%%-----------------------------------------------------------------------------
%%% HELPERS
%%%-----------------------------------------------------------------------------

cd(Type, Params) ->
    #{type => Type, params => Params}.

part(ContentDisposition) ->
    nhttp_form_data:part([{<<"content-disposition">>, ContentDisposition}]).
