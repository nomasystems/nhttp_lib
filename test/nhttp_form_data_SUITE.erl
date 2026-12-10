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
%% CT CALLBACKS
%%%-----------------------------------------------------------------------------
all() ->
    [
        {group, content_disposition},
        {group, part},
        {group, headers}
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
            part_filename_star_alone_is_refused,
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
        ]},
        {headers, [parallel], [
            headers_field,
            headers_quote_in_name,
            headers_backslash_and_percent_stay,
            headers_newlines_in_name,
            headers_filename_escapes,
            headers_file_default_content_type,
            headers_file_given_content_type,
            headers_empty_filename,
            headers_field_with_content_type,
            headers_raw_utf8,
            headers_refuse_control_octets,
            headers_read_back_by_part
        ]}
    ].

%%%-----------------------------------------------------------------------------
%% CONTENT-DISPOSITION
%%%-----------------------------------------------------------------------------
-doc """
RFC 2183 Section 2: the type and the parameter names are
case-insensitive. Values keep their case.
""".
disposition_folds_case(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"A">>}, {<<"filename">>, <<"F.TXT">>}])},
        nhttp_form_data:parse_content_disposition(<<"Form-Data; NAME=\"A\"; FileName=F.TXT">>)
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

disposition_keeps_repeated_parameters(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}, {<<"name">>, <<"b">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=a; name=b">>)
    ).

-doc """
RFC 822 Section 3.3: `quoted-pair = "\" CHAR`. The parser removes the
backslash.
""".
disposition_quoted_pair(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a\"b">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\\\"b\"">>)
    ),
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a\\b">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\\\\b\"">>)
    ).

disposition_token_values(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data;name=a">>)
    ).

disposition_type_only(_Config) ->
    ?assertEqual(
        {ok, cd(<<"attachment">>, [])},
        nhttp_form_data:parse_content_disposition(<<"attachment">>)
    ).

disposition_with_filename(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}, {<<"filename">>, <<"f.txt">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\"; filename=\"f.txt\"">>)
    ).

disposition_with_name(_Config) ->
    ?assertEqual(
        {ok, cd(<<"form-data">>, [{<<"name">>, <<"a">>}])},
        nhttp_form_data:parse_content_disposition(<<"form-data; name=\"a\"">>)
    ).

%%%-----------------------------------------------------------------------------
%% PART
%%%-----------------------------------------------------------------------------
-doc """
A WHATWG sender writes `\` unescaped. The RFC receiver reads it as a
quoted-pair.
""".
part_backslash_is_a_quoted_pair(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"f">>, filename => <<"C:dirx.txt">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"f\"; filename=\"C:\\dir\\x.txt\"">>)
    ).

%% RFC 7578 Section 4.4: a part without a Content-Type is `text/plain`.
part_default_content_type(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a">>, filename => <<"f">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=a; filename=f">>)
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

part_empty_name(_Config) ->
    ?assertEqual(
        {ok, #{name => <<>>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"\"">>)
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

-doc """
A caller that keys an upload on `filename` must not read this part as a
plain field. RFC 7578 Section 4.2 forbids `filename*`.
""".
part_filename_star_alone_is_refused(_Config) ->
    ?assertEqual(
        {error, extended_filename},
        part(<<"form-data; name=\"f\"; filename*=UTF-8''x.txt">>)
    ),
    ?assertEqual(
        {error, extended_filename},
        part(<<"form-data; name=\"f\"; filename*=UTF-8''x.txt; filename*=UTF-8''y.txt">>)
    ),
    ?assertEqual(
        {error, extended_filename},
        part(<<"form-data; FILENAME*=UTF-8''x.txt; name=f">>)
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

%% The codecs give lowercase names, so the lookup is exact.
part_header_name_is_exact(_Config) ->
    ?assertEqual(
        {error, missing_content_disposition},
        nhttp_form_data:part([{<<"Content-Disposition">>, <<"form-data; name=a">>}])
    ).

part_invalid_content_disposition(_Config) ->
    ?assertEqual({error, invalid_content_disposition}, part(<<"form-data; name">>)).

part_missing_content_disposition(_Config) ->
    ?assertEqual({error, missing_content_disposition}, nhttp_form_data:part([])),
    ?assertEqual(
        {error, missing_content_disposition},
        nhttp_form_data:part([{<<"content-type">>, <<"text/plain">>}])
    ).

part_missing_name(_Config) ->
    ?assertEqual({error, missing_name}, part(<<"form-data">>)),
    ?assertEqual({error, missing_name}, part(<<"form-data; filename=\"f.txt\"">>)).

part_name(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a">>, content_type => <<"text/plain">>}},
        nhttp_form_data:part([{<<"content-disposition">>, <<"form-data; name=\"a\"">>}])
    ).

part_not_form_data(_Config) ->
    ?assertEqual({error, not_form_data}, part(<<"attachment; name=a">>)),
    ?assertEqual({error, not_form_data}, part(<<"inline">>)).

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

part_quoted_pair(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a\"b">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"a\\\"b\"">>)
    ),
    ?assertEqual(
        {ok, #{name => <<"a\\b">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"a\\\\b\"">>)
    ).

%% RFC 7578 Section 5.1: a filename can carry raw UTF-8.
part_raw_utf8_filename(_Config) ->
    Filename = <<"caf", 16#C3, 16#A9, ".txt">>,
    ?assertEqual(
        {ok, #{name => <<"f">>, filename => Filename, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"f\"; filename=\"", Filename/binary, "\"">>)
    ).

part_repeated_content_disposition(_Config) ->
    Headers = [
        {<<"content-disposition">>, <<"form-data; name=a">>},
        {<<"content-disposition">>, <<"form-data; name=a">>}
    ],
    ?assertEqual({error, invalid_content_disposition}, nhttp_form_data:part(Headers)).

part_repeated_content_type(_Config) ->
    Headers = [
        {<<"content-disposition">>, <<"form-data; name=a">>},
        {<<"content-type">>, <<"text/plain">>},
        {<<"content-type">>, <<"text/plain">>}
    ],
    ?assertEqual({error, invalid_content_type}, nhttp_form_data:part(Headers)).

part_repeated_filename(_Config) ->
    ?assertEqual(
        {error, duplicate_parameter},
        part(<<"form-data; name=a; filename=x.txt; filename=y.php">>)
    ).

part_repeated_name(_Config) ->
    ?assertEqual({error, duplicate_parameter}, part(<<"form-data; name=a; name=b">>)),
    ?assertEqual({error, duplicate_parameter}, part(<<"form-data; name=a; Name=a">>)).

part_repeated_other_parameter(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a">>, content_type => <<"text/plain">>}},
        part(<<"form-data; x=1; name=a; x=2">>)
    ).

-doc """
A WHATWG sender writes a trailing `\` unescaped. The quoted-pair `\"` then
takes the closing DQUOTE, so the value never ends.
""".
part_trailing_backslash_is_refused(_Config) ->
    ?assertEqual({error, invalid_content_disposition}, part(<<"form-data; name=\"a\\\"">>)),
    ?assertEqual(
        {error, invalid_content_disposition},
        part(<<"form-data; name=\"a\\\"; filename=\"x\"">>)
    ).

-doc """
The WHATWG form submission algorithm writes `"`, CR and LF as `%22`,
`%0D` and `%0A`. RFC 7578 has no such escape, so the octets stay.
""".
part_whatwg_escapes_stay(_Config) ->
    ?assertEqual(
        {ok, #{name => <<"a%22b">>, filename => <<"x%0Ay">>, content_type => <<"text/plain">>}},
        part(<<"form-data; name=\"a%22b\"; filename=\"x%0Ay\"">>)
    ).

%%%-----------------------------------------------------------------------------
%% HEADERS
%%%-----------------------------------------------------------------------------
%% WHATWG HTML 4.10.22.8: "The user agent must not perform any other escapes."
headers_backslash_and_percent_stay(_Config) ->
    ?assertEqual(<<"form-data; name=\"a\\b\"">>, disposition(<<"a\\b">>, #{})),
    ?assertEqual(<<"form-data; name=\"a%b\"">>, disposition(<<"a%b">>, #{})),
    ?assertEqual(<<"form-data; name=\"a%22b\"">>, disposition(<<"a%22b">>, #{})).

-doc """
WHATWG HTML 4.10.22.4: a file input with no file is a file with an empty
name and type `application/octet-stream`.
""".
headers_empty_filename(_Config) ->
    ?assertEqual(
        {ok, [
            {<<"content-disposition">>, <<"form-data; name=\"f_none\"; filename=\"\"">>},
            {<<"content-type">>, <<"application/octet-stream">>}
        ]},
        nhttp_form_data:headers(<<"f_none">>, #{filename => <<>>})
    ).

headers_field(_Config) ->
    ?assertEqual(
        {ok, [{<<"content-disposition">>, <<"form-data; name=\"title\"">>}]},
        nhttp_form_data:headers(<<"title">>, #{})
    ).

%% RFC 7578 Section 4.4 allows a Content-Type on any part.
headers_field_with_content_type(_Config) ->
    ?assertEqual(
        {ok, [
            {<<"content-disposition">>, <<"form-data; name=\"doc\"">>},
            {<<"content-type">>, <<"application/json">>}
        ]},
        nhttp_form_data:headers(<<"doc">>, #{content_type => <<"application/json">>})
    ).

-doc """
RFC 7578 Section 4.4: a file without a known type is
`application/octet-stream`.
""".
headers_file_default_content_type(_Config) ->
    ?assertEqual(
        {ok, [
            {<<"content-disposition">>, <<"form-data; name=\"f\"; filename=\"a.bin\"">>},
            {<<"content-type">>, <<"application/octet-stream">>}
        ]},
        nhttp_form_data:headers(<<"f">>, #{filename => <<"a.bin">>})
    ).

headers_file_given_content_type(_Config) ->
    ?assertEqual(
        {ok, [
            {<<"content-disposition">>, <<"form-data; name=\"f\"; filename=\"a.txt\"">>},
            {<<"content-type">>, <<"text/plain">>}
        ]},
        nhttp_form_data:headers(<<"f">>, #{
            filename => <<"a.txt">>, content_type => <<"text/plain">>
        })
    ).

%% A filename gets the escapes and no newline normalization.
headers_filename_escapes(_Config) ->
    lists:foreach(
        fun({Filename, Escaped}) ->
            ?assertEqual(
                <<"form-data; name=\"f\"; filename=\"", Escaped/binary, "\"">>,
                disposition(<<"f">>, #{filename => Filename}),
                Filename
            )
        end,
        [
            {<<"q\"uote.txt">>, <<"q%22uote.txt">>},
            {<<"a\rb">>, <<"a%0Db">>},
            {<<"a\nb">>, <<"a%0Ab">>},
            {<<"a\r\nb">>, <<"a%0D%0Ab">>},
            {<<"back\\slash.txt">>, <<"back\\slash.txt">>},
            {<<"C:\\dir\\a%b.txt">>, <<"C:\\dir\\a%b.txt">>}
        ]
    ).

-doc """
WHATWG HTML 4.10.22.8: a lone CR or LF in a name becomes CRLF, then CR and
LF become `%0D` and `%0A`.
""".
headers_newlines_in_name(_Config) ->
    lists:foreach(
        fun({Name, Escaped}) ->
            ?assertEqual(
                <<"form-data; name=\"", Escaped/binary, "\"">>, disposition(Name, #{}), Name
            )
        end,
        [
            {<<"a\r\nb">>, <<"a%0D%0Ab">>},
            {<<"a\rb">>, <<"a%0D%0Ab">>},
            {<<"a\nb">>, <<"a%0D%0Ab">>},
            {<<"a\n\rb">>, <<"a%0D%0A%0D%0Ab">>},
            {<<"\r\r\n">>, <<"%0D%0A%0D%0A">>}
        ]
    ).

%% WHATWG HTML 4.10.22.8: `"` becomes `%22`.
headers_quote_in_name(_Config) ->
    ?assertEqual(<<"form-data; name=\"a%22b\"">>, disposition(<<"a\"b">>, #{})).

%% RFC 7578 Section 5.1: names and filenames can be raw UTF-8.
headers_raw_utf8(_Config) ->
    Name = <<16#C3, 16#B1, "ame">>,
    Filename = <<"na", 16#C3, 16#AF, "ve.txt">>,
    ?assertEqual(
        <<"form-data; name=\"", Name/binary, "\"; filename=\"", Filename/binary, "\"">>,
        disposition(Name, #{filename => Filename})
    ).

headers_read_back_by_part(_Config) ->
    {ok, Headers} = nhttp_form_data:headers(
        <<"upload">>, #{filename => <<"report 2026.pdf">>, content_type => <<"application/pdf">>}
    ),
    ?assertEqual(
        {ok, #{
            name => <<"upload">>,
            filename => <<"report 2026.pdf">>,
            content_type => <<"application/pdf">>
        }},
        nhttp_form_data:part(Headers)
    ).

headers_refuse_control_octets(_Config) ->
    ?assertEqual(
        {error, {invalid_field, invalid_field_value_char, <<"content-disposition">>}},
        nhttp_form_data:headers(<<"a", 0, "b">>, #{})
    ),
    ?assertEqual(
        {error, {invalid_field, invalid_field_value_char, <<"content-disposition">>}},
        nhttp_form_data:headers(<<"a">>, #{filename => <<"x", 16#7F>>})
    ),
    ?assertEqual(
        {error, {invalid_field, invalid_field_value_char, <<"content-type">>}},
        nhttp_form_data:headers(<<"a">>, #{content_type => <<"text/plain\r\nx: y">>})
    ),
    ?assertEqual(
        {error, {invalid_field, field_value_edge_whitespace, <<"content-type">>}},
        nhttp_form_data:headers(<<"a">>, #{filename => <<"a">>, content_type => <<"text/plain ">>})
    ).

%%%-----------------------------------------------------------------------------
%% HELPERS
%%%-----------------------------------------------------------------------------
cd(Type, Params) ->
    #{type => Type, params => Params}.

disposition(Name, Opts) ->
    {ok, [{<<"content-disposition">>, Value} | _]} = nhttp_form_data:headers(Name, Opts),
    Value.

part(ContentDisposition) ->
    nhttp_form_data:part([{<<"content-disposition">>, ContentDisposition}]).
