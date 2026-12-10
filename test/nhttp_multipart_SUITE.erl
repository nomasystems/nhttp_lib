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
%% CT CALLBACKS
%%%-----------------------------------------------------------------------------
all() ->
    [
        {group, boundary},
        {group, decoder},
        {group, decode},
        {group, delimiter},
        {group, close},
        {group, part_headers},
        {group, limits},
        {group, finish},
        {group, vectors},
        {group, binary_cost},
        {group, encode}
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
            quoted_pair_in_boundary,
            invalid_media_type,
            not_multipart,
            any_multipart_subtype,
            type_and_name_fold_case
        ]},
        {decoder, [parallel], [
            decoder_checks_boundary,
            decoder_accepts_seventy_octet_boundary,
            decoder_accepts_limits,
            decoder_refuses_limit_value,
            decoder_refuses_unknown_limit
        ]},
        {decode, [parallel], [
            one_part,
            two_parts,
            no_preamble,
            preamble,
            preamble_of_empty_lines,
            boundary_mid_line_in_preamble,
            bare_lf_before_boundary_in_preamble,
            epilogue,
            part_without_headers,
            part_without_body,
            part_with_empty_body_line,
            empty_input,
            zero_parts,
            body_ends_with_crlf,
            other_boundary_in_body,
            boundary_mid_line_in_body,
            cr_before_delimiter,
            bare_lf_before_boundary_in_body,
            bare_lf_before_inner_delimiter,
            body_slices_hold_the_input,
            two_body_events_at_most,
            epilogue_is_discarded_after_done
        ]},
        {delimiter, [parallel], [
            padding_after_first_delimiter,
            padding_after_inner_delimiter,
            padding_after_close_delimiter,
            padding_before_close_dashes,
            boundary_prefix_in_body,
            boundary_prefix_at_first_delimiter,
            single_dash_after_boundary,
            bare_cr_after_boundary,
            bare_lf_after_first_boundary,
            bare_lf_after_padding,
            bare_lf_after_inner_boundary
        ]},
        {close, [parallel], [
            close_alone,
            close_then_padding,
            close_then_crlf_and_epilogue,
            close_then_junk,
            close_then_dash,
            close_then_bare_lf,
            close_then_padding_and_junk,
            close_then_cr_and_junk,
            close_then_cr_at_end,
            close_padding_over_limit
        ]},
        {part_headers, [parallel], [
            header_names_are_lowercase,
            header_value_ows_is_trimmed,
            header_value_obs_text,
            header_without_colon,
            header_name_not_token,
            header_obs_fold,
            header_value_nul,
            header_value_bare_cr,
            bare_lf_inside_header_block,
            bare_lf_ends_header_block,
            bare_lf_opens_header_block
        ]},
        {limits, [parallel], [
            max_header_size_at_limit,
            max_header_size_over_limit,
            max_header_size_counts_padding,
            max_header_size_bounds_incomplete_block,
            max_headers_count_at_limit,
            max_headers_count_over_limit,
            max_parts_at_limit,
            max_parts_over_limit,
            max_parts_zero_parts
        ]},
        {finish, [parallel], [
            finish_in_preamble,
            finish_after_boundary,
            finish_after_single_dash,
            finish_inside_headers,
            finish_inside_body,
            finish_inside_delimiter,
            finish_after_done,
            finish_after_close_padding
        ]},
        {vectors, [parallel], [
            vector_chrome_158_form,
            vector_chrome_158_empty,
            vector_firefox_161_form,
            vector_firefox_161_empty,
            vector_curl_8_23_form,
            vector_go_1_27_form
        ]},
        {binary_cost, [], [
            decode_64k_x16_allocates_below_delimiter
        ]},
        {encode, [parallel], [
            encode_one_part,
            encode_two_parts,
            encode_iodata_body,
            encode_part_without_headers,
            encode_no_parts,
            encoded_size_equals_encode,
            part_head_positions,
            close_octets,
            part_head_refuses_value,
            part_head_refuses_name,
            encode_refuses_invalid_field,
            new_boundary_is_random_token,
            content_type_token_boundary,
            content_type_quoted_boundary,
            content_type_refuses_subtype,
            content_type_refuses_boundary,
            part_head_refuses_boundary,
            close_refuses_boundary,
            encode_refuses_boundary,
            encoded_size_refuses_boundary,
            encode_equals_chrome_158_form,
            encode_equals_firefox_161_form,
            encode_equals_curl_8_23_form
        ]}
    ].

%%%-----------------------------------------------------------------------------
%% BOUNDARY
%%%-----------------------------------------------------------------------------
any_multipart_subtype(_Config) ->
    ?assertEqual({ok, <<"abc">>}, boundary(<<"multipart/mixed; boundary=abc">>)),
    ?assertEqual({ok, <<"abc">>}, boundary(<<"multipart/form-data; boundary=abc">>)),
    ?assertEqual({ok, <<"abc">>}, boundary(<<"multipart/byteranges; boundary=abc">>)).

empty_boundary(_Config) ->
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=\"\"">>)).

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

invalid_media_type(_Config) ->
    lists:foreach(
        fun(Value) -> ?assertEqual({error, invalid_media_type}, boundary(Value), Value) end,
        [
            <<>>,
            <<"multipart">>,
            <<"multipart/form-data; boundary">>,
            <<"multipart/form-data; boundary=\"ab">>,
            <<"multipart/form-data\r\nx: y; boundary=ab">>
        ]
    ).

missing_boundary(_Config) ->
    ?assertEqual({error, missing_boundary}, boundary(<<"multipart/form-data">>)),
    ?assertEqual({error, missing_boundary}, boundary(<<"multipart/form-data; charset=utf-8">>)).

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

not_multipart(_Config) ->
    ?assertEqual({error, not_multipart}, boundary(<<"text/plain">>)),
    ?assertEqual({error, not_multipart}, boundary(<<"text/plain;boundary=abc">>)),
    ?assertEqual({error, not_multipart}, boundary(<<"application/multipart;boundary=abc">>)).

one_octet_boundary(_Config) ->
    ?assertEqual({ok, <<"x">>}, boundary(<<"multipart/mixed;boundary=x">>)).

quoted_boundary_with_space(_Config) ->
    ?assertEqual(
        {ok, <<"gc0p4Jq0M2Yt08j34c0p a">>},
        boundary(<<"multipart/mixed; boundary=\"gc0p4Jq0M2Yt08j34c0p a\"">>)
    ).

-doc """
No `bchar` needs a quoted-pair, so a boundary that holds one does not come
from a conforming sender. Go `mime/multipart` keeps the backslash.
""".
quoted_pair_in_boundary(_Config) ->
    ?assertEqual(
        {error, invalid_boundary}, boundary(<<"multipart/form-data; boundary=\"a\\b\"">>)
    ),
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed; boundary=\"\\a\"">>)),
    ?assertEqual({ok, <<"a b">>}, boundary(<<"multipart/mixed; boundary=\"a b\"">>)),
    ?assertEqual(
        {ok, <<"ab">>}, boundary(<<"multipart/mixed; x=\"\\q\"; boundary=\"ab\"">>)
    ).

repeated_boundary(_Config) ->
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=a;boundary=a">>)),
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=a;Boundary=b">>)).

%% RFC 2046 Section 5.1.1: `boundary := 0*69<bchars> bcharsnospace`.
seventy_octet_boundary(_Config) ->
    B = binary:copy(<<"a">>, 70),
    ?assertEqual({ok, B}, boundary(<<"multipart/mixed;boundary=", B/binary>>)).

seventy_one_octet_boundary(_Config) ->
    B = binary:copy(<<"a">>, 71),
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=", B/binary>>)).

token_boundary(_Config) ->
    ?assertEqual(
        {ok, <<"----WebKitFormBoundary7MA4YWxk">>},
        boundary(<<"multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxk">>)
    ).

trailing_space(_Config) ->
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=\"ab \"">>)),
    ?assertEqual({error, invalid_boundary}, boundary(<<"multipart/mixed;boundary=\" \"">>)).

-doc """
RFC 9110 Section 8.3.1: type, subtype and parameter names are
case-insensitive. The boundary keeps its case.
""".
type_and_name_fold_case(_Config) ->
    ?assertEqual({ok, <<"AbC">>}, boundary(<<"MULTIPART/Form-Data; BOUNDARY=AbC">>)).

%%%-----------------------------------------------------------------------------
%% DECODER
%%%-----------------------------------------------------------------------------
decoder_accepts_limits(_Config) ->
    Limits = #{max_header_size => 1, max_headers_count => infinity, max_parts => 1000},
    ?assertMatch({ok, _}, nhttp_multipart:decoder(<<"bnd">>, Limits)).

decoder_accepts_seventy_octet_boundary(_Config) ->
    B = binary:copy(<<"a">>, 70),
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(B, <<"--", B/binary, "\r\n\r\nx\r\n--", B/binary, "--">>, #{})
    ).

decoder_checks_boundary(_Config) ->
    lists:foreach(
        fun(Boundary) ->
            ?assertEqual(
                {error, invalid_boundary}, nhttp_multipart:decoder(Boundary, #{}), Boundary
            )
        end,
        [<<>>, <<"ab ">>, binary:copy(<<"a">>, 71), <<"a\rb">>, <<"a\nb">>, <<"a!b">>]
    ).

decoder_refuses_limit_value(_Config) ->
    lists:foreach(
        fun({Key, Value}) ->
            ?assertEqual(
                {error, {invalid_limit, Key}},
                nhttp_multipart:decoder(<<"bnd">>, #{Key => Value}),
                {Key, Value}
            )
        end,
        [
            {max_parts, none},
            {max_parts, 0},
            {max_header_size, -1},
            {max_headers_count, 1.5},
            {max_header_size, <<"8192">>}
        ]
    ).

decoder_refuses_unknown_limit(_Config) ->
    ?assertEqual(
        {error, {invalid_limit, max_part}}, nhttp_multipart:decoder(<<"bnd">>, #{max_part => 1})
    ),
    ?assertEqual(
        {error, {invalid_limit, <<"max_parts">>}},
        nhttp_multipart:decoder(<<"bnd">>, #{max_parts => 1, <<"max_parts">> => 1})
    ).

%%%-----------------------------------------------------------------------------
%% DECODE
%%%-----------------------------------------------------------------------------
-doc """
A parser that splits on a bare LF before `--B` reads a part here that a
CRLF-only parser reads as data, so `\n--B` is neither.
""".
bare_lf_before_boundary_in_body(_Config) ->
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\n\r\nx\n--bnd--\r\n--bnd--">>)),
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\n\r\n\n--bnd\r\n\r\ny\r\n--bnd--">>)),
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\n\r\nx\r\n-\n--bndx\r\n--bnd--">>)).

bare_lf_before_boundary_in_preamble(_Config) ->
    ?assertEqual(
        {error, bare_lf},
        run(
            <<"B">>,
            <<"x\n--B\r\ncd: a\r\n\r\nA\r\n--B\r\ncd: b\r\n\r\nB\r\n--B--\r\n">>,
            #{}
        )
    ),
    ?assertEqual({error, bare_lf}, run(<<"\n--bnd\r\n\r\nx\r\n--bnd--">>)),
    ?assertEqual({error, bare_lf}, run(<<"pre\r\n\n--bndx">>)).

bare_lf_before_inner_delimiter(_Config) ->
    ?assertEqual(
        {error, bare_lf},
        run(
            <<"B">>,
            <<
                "--B\r\ncd: a\r\n\r\nx\n--B\r\ncd: evil\r\n\r\n"
                "payload\r\n--B--\r\n"
            >>,
            #{}
        )
    ).

body_ends_with_crlf(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x\r\n">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n\r\n--bnd--">>)
    ).

body_slices_hold_the_input(_Config) ->
    Payload = binary:copy(<<"0123456789abcdef">>, 4096),
    Input = <<"--bnd\r\n\r\n", Payload/binary, "\r\n--bnd--">>,
    {ok, D0} = nhttp_multipart:decoder(<<"bnd">>, #{}),
    {ok, [{headers, []}, {body, Slice}, end_of_part, done], _D1} =
        nhttp_multipart:decode(Input, D0),
    ?assertEqual(Payload, Slice),
    ?assertEqual(byte_size(Input), binary:referenced_byte_size(Slice)).

%% RFC 2046 Section 5.1.1: a delimiter starts with CRLF.
boundary_mid_line_in_body(_Config) ->
    Data = <<"x--bnd\r\ny --bnd--\r\n\t--bnd">>,
    ?assertEqual(
        {ok, [{headers, []}, {body, Data}, end_of_part, done]},
        run(<<"--bnd\r\n\r\n", Data/binary, "\r\n--bnd--">>)
    ).

boundary_mid_line_in_preamble(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"pre--bnd--\r\nmore --bnd\r\n--bnd\r\n\r\nx\r\n--bnd--">>)
    ).

cr_before_delimiter(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x\r">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\r\n--bnd--">>)
    ),
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"\r\r\r">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\n\r\r\r\r\n--bnd--">>)
    ).

empty_input(_Config) ->
    ?assertEqual({error, truncated}, run(<<>>)).

epilogue(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd--\r\nepilogue\r\n--bnd\r\n\r\ny\r\n--bnd--\r\n">>)
    ).

epilogue_is_discarded_after_done(_Config) ->
    {ok, D0} = nhttp_multipart:decoder(<<"bnd">>, #{}),
    {ok, [done], D1} = nhttp_multipart:decode(<<"--bnd--\r\n">>, D0),
    {ok, [], D2} = nhttp_multipart:decode(<<"garbage\r\n--bnd\r\n\r\nx\r\n--bnd--">>, D1),
    {ok, [], D3} = nhttp_multipart:decode(<<"\n\r\0">>, D2),
    ?assertEqual(ok, nhttp_multipart:finish(D3)).

no_preamble(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd--">>)
    ).

one_part(_Config) ->
    ?assertEqual(
        {ok, [{headers, [{<<"a">>, <<"1">>}]}, {body, <<"hello">>}, end_of_part, done]},
        run(<<"--bnd\r\na: 1\r\n\r\nhello\r\n--bnd--\r\n">>)
    ).

other_boundary_in_body(_Config) ->
    Data = <<"a\r\n--other\r\nb\r\n--bn\r\nc\r\n--\r\n-\r\n\r">>,
    ?assertEqual(
        {ok, [{headers, []}, {body, Data}, end_of_part, done]},
        run(<<"--bnd\r\n\r\n", Data/binary, "\r\n--bnd--">>)
    ).

part_with_empty_body_line(_Config) ->
    ?assertEqual(
        {ok, [{headers, [{<<"a">>, <<"1">>}]}, end_of_part, done]},
        run(<<"--bnd\r\na: 1\r\n\r\n\r\n--bnd--">>)
    ).

%% RFC 2046 Section 5.1.1: `body-part := MIME-part-headers [CRLF *OCTET]`.
part_without_body(_Config) ->
    ?assertEqual(
        {ok, [{headers, [{<<"a">>, <<"1">>}]}, end_of_part, done]},
        run(<<"--bnd\r\na: 1\r\n\r\n--bnd--">>)
    ),
    ?assertEqual(
        {ok, [{headers, []}, end_of_part, {headers, []}, end_of_part, done]},
        run(<<"--bnd\r\n\r\n--bnd\r\n\r\n--bnd--">>)
    ).

part_without_headers(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"body">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nbody\r\n--bnd--">>)
    ).

preamble(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"This is the preamble.\r\nline two\r\n--bnd\r\n\r\nx\r\n--bnd--">>)
    ).

%% RFC 9110 Section 14.6: extra CRLFs can come before the first boundary.
preamble_of_empty_lines(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"\r\n\r\n--bnd\r\n\r\nx\r\n--bnd--">>)
    ).

two_body_events_at_most(_Config) ->
    {ok, D0} = nhttp_multipart:decoder(<<"bnd">>, #{}),
    {ok, E1, D1} = nhttp_multipart:decode(<<"--bnd\r\n\r\nabc\r\n--bn">>, D0),
    ?assertEqual([{headers, []}, {body, <<"abc">>}], E1),
    {ok, E2, D2} = nhttp_multipart:decode(<<"x\r\n-">>, D1),
    ?assertEqual([{body, <<"\r\n--bn">>}, {body, <<"x">>}], E2),
    {ok, E3, D3} = nhttp_multipart:decode(<<"y">>, D2),
    ?assertEqual([{body, <<"\r\n-">>}, {body, <<"y">>}], E3),
    {ok, E4, D4} = nhttp_multipart:decode(<<"\r">>, D3),
    ?assertEqual([], E4),
    {ok, E5, D5} = nhttp_multipart:decode(<<"\n--bnd--">>, D4),
    ?assertEqual([end_of_part, done], E5),
    ?assertEqual(ok, nhttp_multipart:finish(D5)).

two_parts(_Config) ->
    ?assertEqual(
        {ok, [
            {headers, [{<<"a">>, <<"1">>}]},
            {body, <<"one">>},
            end_of_part,
            {headers, [{<<"b">>, <<"2">>}, {<<"c">>, <<"3">>}]},
            {body, <<"two">>},
            end_of_part,
            done
        ]},
        run(<<"--bnd\r\na: 1\r\n\r\none\r\n--bnd\r\nb: 2\r\nc: 3\r\n\r\ntwo\r\n--bnd--\r\n">>)
    ).

zero_parts(_Config) ->
    ?assertEqual({ok, [done]}, run(<<"--bnd--">>)),
    ?assertEqual({ok, [done]}, run(<<"--bnd--\r\n">>)),
    ?assertEqual({ok, [done]}, run(<<"preamble\r\n--bnd--\r\n">>)).

%%%-----------------------------------------------------------------------------
%% DELIMITER
%%%-----------------------------------------------------------------------------
bare_cr_after_boundary(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\rx">>)),
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\r\n">>)).

bare_lf_after_first_boundary(_Config) ->
    ?assertEqual({error, bare_lf}, run(<<"--bnd\n\r\nx\r\n--bnd--">>)).

bare_lf_after_inner_boundary(_Config) ->
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\n\r\nx\r\n--bnd\n\r\ny\r\n--bnd--">>)).

bare_lf_after_padding(_Config) ->
    ?assertEqual({error, bare_lf}, run(<<"--bnd \n\r\nx\r\n--bnd--">>)).

boundary_prefix_at_first_delimiter(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bndx\r\n\r\nx\r\n--bnd--">>)),
    ?assertEqual({error, invalid_delimiter}, run(<<"pre\r\n--bnd-x\r\n">>)).

%% RFC 2046 Section 5.1: the delimiter MUST NOT be the prefix of a line.
boundary_prefix_in_body(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\n\r\nx\r\n--bndx\r\n--bnd--">>)).

padding_after_close_delimiter(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd-- \t\r\nepilogue">>)
    ).

%% RFC 2046 Section 5.1.1: receivers MUST handle transport padding.
padding_after_first_delimiter(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"--bnd \t \r\n\r\nx\r\n--bnd--">>)
    ).

padding_after_inner_delimiter(_Config) ->
    ?assertEqual(
        {ok, [
            {headers, []},
            {body, <<"x">>},
            end_of_part,
            {headers, []},
            {body, <<"y">>},
            end_of_part,
            done
        ]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd\t\r\n\r\ny\r\n--bnd--">>)
    ).

padding_before_close_dashes(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\n\r\nx\r\n--bnd --">>)).

single_dash_after_boundary(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\n\r\nx\r\n--bnd-x">>)).

%%%-----------------------------------------------------------------------------
%% CLOSE
%%%-----------------------------------------------------------------------------
-doc """
RFC 2046 Section 5.1.1:
`close-delimiter transport-padding [CRLF epilogue]`.
""".
close_alone(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd--">>)
    ).

-doc """
The padding after `--` counts toward `max_header_size`, as the padding
after a delimiter does.
""".
close_padding_over_limit(_Config) ->
    ?assertEqual({ok, [done]}, run(<<"--bnd--   \r\n">>, #{max_header_size => 3})),
    ?assertEqual({error, header_too_large}, run(<<"--bnd--    \r\n">>, #{max_header_size => 3})).

close_then_bare_lf(_Config) ->
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\n\r\nx\r\n--bnd--\n">>)),
    ?assertEqual({error, bare_lf}, run(<<"--bnd-- \nepilogue">>)).

close_then_cr_and_junk(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd--\rx">>)),
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd--\r\r\n">>)).

close_then_cr_at_end(_Config) ->
    ?assertEqual({error, truncated}, run(<<"--bnd\r\n\r\nx\r\n--bnd--\r">>)),
    ?assertEqual({error, truncated}, run(<<"--bnd-- \r">>)).

close_then_crlf_and_epilogue(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd--\r\nepilogue\n\r--bnd--x">>)
    ).

close_then_dash(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\n\r\nx\r\n--bnd---">>)),
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\n\r\nx\r\n--bnd---\r\n">>)).

close_then_junk(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\n\r\nx\r\n--bnd--junk">>)),
    ?assertEqual(
        {error, invalid_delimiter},
        run(
            <<"B">>,
            <<
                "--B\r\n\r\nx\r\n--B--x\r\n--B\r\ncd: evil\r\n\r\n"
                "p\r\n--B--\r\n"
            >>,
            #{}
        )
    ).

close_then_padding(_Config) ->
    ?assertEqual(
        {ok, [{headers, []}, {body, <<"x">>}, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd-- \t">>)
    ),
    ?assertEqual({ok, [done]}, run(<<"--bnd--\t\t ">>)).

close_then_padding_and_junk(_Config) ->
    ?assertEqual({error, invalid_delimiter}, run(<<"--bnd\r\n\r\nx\r\n--bnd-- \tx\r\n">>)).

%%%-----------------------------------------------------------------------------
%% PART HEADERS
%%%-----------------------------------------------------------------------------
bare_lf_ends_header_block(_Config) ->
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\na: b\n\nvalue\r\n--bnd--\r\n">>)),
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\na: b\r\n\nvalue\r\n--bnd--\r\n">>)).

bare_lf_inside_header_block(_Config) ->
    ?assertEqual({error, bare_lf}, run(part(<<"a: b\nc: d\r\n\r\n">>))).

bare_lf_opens_header_block(_Config) ->
    ?assertEqual({error, bare_lf}, run(<<"--bnd\r\n\nvalue\r\n--bnd--">>)).

header_name_not_token(_Config) ->
    lists:foreach(
        fun(Block) -> ?assertEqual({error, invalid_header}, run(part(Block)), Block) end,
        [<<"a b: c\r\n\r\n">>, <<"a\"b: c\r\n\r\n">>, <<": c\r\n\r\n">>, <<"a : c\r\n\r\n">>]
    ).

header_names_are_lowercase(_Config) ->
    ?assertEqual(
        {ok, [
            {headers, [
                {<<"content-disposition">>, <<"form-data; name=\"a\"">>},
                {<<"content-type">>, <<"text/plain">>},
                {<<"x-custom">>, <<"V">>}
            ]},
            {body, <<"x">>},
            end_of_part,
            done
        ]},
        run(
            part(<<
                "Content-Disposition: form-data; name=\"a\"\r\n"
                "Content-Type: text/plain\r\n"
                "X-CUSTOM: V\r\n\r\n"
            >>)
        )
    ).

header_obs_fold(_Config) ->
    ?assertEqual({error, invalid_header}, run(part(<<"a: b\r\n c\r\n\r\n">>))),
    ?assertEqual({error, invalid_header}, run(part(<<"a: b\r\n\tc\r\n\r\n">>))).

header_value_bare_cr(_Config) ->
    ?assertEqual({error, invalid_header}, run(part(<<"a: b\rc\r\n\r\n">>))).

header_value_nul(_Config) ->
    ?assertEqual({error, invalid_header}, run(part(<<"a: b", 0, "c\r\n\r\n">>))).

header_value_obs_text(_Config) ->
    ?assertEqual(
        {ok, [
            {headers, [{<<"a">>, <<16#80, 16#FF, 16#C3, 16#A9>>}]},
            {body, <<"x">>},
            end_of_part,
            done
        ]},
        run(part(<<"a: ", 16#80, 16#FF, 16#C3, 16#A9, "\r\n\r\n">>))
    ).

header_value_ows_is_trimmed(_Config) ->
    ?assertEqual(
        {ok, [
            {headers, [{<<"a">>, <<"v w">>}, {<<"b">>, <<>>}]}, {body, <<"x">>}, end_of_part, done
        ]},
        run(part(<<"a:  \t v w \t\r\nb:\r\n\r\n">>))
    ).

header_without_colon(_Config) ->
    ?assertEqual({error, invalid_header}, run(part(<<"nocolon\r\n\r\n">>))).

%%%-----------------------------------------------------------------------------
%% LIMITS
%%%-----------------------------------------------------------------------------
%% The size of a block is each field line with its CRLF: 6 + 8 octets.
max_header_size_at_limit(_Config) ->
    ?assertMatch(
        {ok, [{headers, [_, _]} | _]},
        run(part(<<"a: 1\r\nbb: 22\r\n\r\n">>), #{max_header_size => 14})
    ).

max_header_size_bounds_incomplete_block(_Config) ->
    {ok, D0} = nhttp_multipart:decoder(<<"bnd">>, #{max_header_size => 10}),
    {ok, [], D1} = nhttp_multipart:decode(<<"--bnd\r\na: 1234567">>, D0),
    ?assertEqual({error, header_too_large}, nhttp_multipart:decode(<<"89">>, D1)),
    {ok, D2} = nhttp_multipart:decoder(<<"bnd">>, #{max_header_size => 10}),
    Long = binary:copy(<<"x">>, 1000),
    ?assertEqual(
        {error, header_too_large}, nhttp_multipart:decode(<<"--bnd\r\na: ", Long/binary>>, D2)
    ).

max_header_size_counts_padding(_Config) ->
    Body = <<"--bnd  \r\na: 1\r\n\r\nx\r\n--bnd--">>,
    ?assertMatch({ok, [{headers, [_]} | _]}, run(Body, #{max_header_size => 8})),
    ?assertEqual({error, header_too_large}, run(Body, #{max_header_size => 7})),
    Spaces = binary:copy(<<" ">>, 100),
    {ok, D0} = nhttp_multipart:decoder(<<"bnd">>, #{max_header_size => 10}),
    ?assertEqual(
        {error, header_too_large}, nhttp_multipart:decode(<<"--bnd", Spaces/binary>>, D0)
    ).

max_header_size_over_limit(_Config) ->
    ?assertEqual(
        {error, header_too_large},
        run(part(<<"a: 1\r\nbb: 223\r\n\r\n">>), #{max_header_size => 14})
    ).

max_headers_count_at_limit(_Config) ->
    ?assertMatch(
        {ok, [{headers, [_, _]} | _]},
        run(part(<<"a: 1\r\nb: 2\r\n\r\n">>), #{max_headers_count => 2})
    ).

max_headers_count_over_limit(_Config) ->
    ?assertEqual(
        {error, too_many_headers},
        run(part(<<"a: 1\r\nb: 2\r\nc: 3\r\n\r\n">>), #{max_headers_count => 2})
    ).

max_parts_at_limit(_Config) ->
    ?assertMatch(
        {ok, [{headers, []}, _, end_of_part, {headers, []}, _, end_of_part, done]},
        run(<<"--bnd\r\n\r\nx\r\n--bnd\r\n\r\ny\r\n--bnd--">>, #{max_parts => 2})
    ).

max_parts_over_limit(_Config) ->
    ?assertEqual(
        {error, too_many_parts},
        run(<<"--bnd\r\n\r\nx\r\n--bnd\r\n\r\ny\r\n--bnd\r\n\r\nz\r\n--bnd--">>, #{max_parts => 2})
    ).

max_parts_zero_parts(_Config) ->
    ?assertEqual({ok, [done]}, run(<<"--bnd--">>, #{max_parts => 1})).

%%%-----------------------------------------------------------------------------
%% FINISH
%%%-----------------------------------------------------------------------------
finish_after_boundary(_Config) ->
    ?assertEqual({error, truncated}, run(<<"--bnd">>)),
    ?assertEqual({error, truncated}, run(<<"--bnd\r">>)),
    ?assertEqual({error, truncated}, run(<<"--bnd\r\n">>)).

finish_after_close_padding(_Config) ->
    {ok, D0} = nhttp_multipart:decoder(<<"bnd">>, #{}),
    {ok, [done], D1} = nhttp_multipart:decode(<<"--bnd-- ">>, D0),
    ?assertEqual(ok, nhttp_multipart:finish(D1)),
    {ok, [], D2} = nhttp_multipart:decode(<<"\r">>, D1),
    ?assertEqual({error, truncated}, nhttp_multipart:finish(D2)),
    {ok, [], D3} = nhttp_multipart:decode(<<"\n">>, D2),
    ?assertEqual(ok, nhttp_multipart:finish(D3)).

finish_after_done(_Config) ->
    {ok, D0} = nhttp_multipart:decoder(<<"bnd">>, #{}),
    ?assertEqual({error, truncated}, nhttp_multipart:finish(D0)),
    {ok, [done], D1} = nhttp_multipart:decode(<<"--bnd--">>, D0),
    ?assertEqual(ok, nhttp_multipart:finish(D1)).

finish_after_single_dash(_Config) ->
    ?assertEqual({error, truncated}, run(<<"--bnd\r\n\r\nx\r\n--bnd-">>)).

finish_in_preamble(_Config) ->
    ?assertEqual({error, truncated}, run(<<"only a preamble\r\n--bn">>)).

finish_inside_body(_Config) ->
    ?assertEqual({error, truncated}, run(<<"--bnd\r\n\r\nxyz">>)),
    ?assertEqual({error, truncated}, run(<<"--bnd\r\n\r\nxyz\r\n--bn">>)).

finish_inside_delimiter(_Config) ->
    ?assertEqual({error, truncated}, run(<<"--bnd\r\n\r\nx\r\n--bnd  ">>)).

finish_inside_headers(_Config) ->
    ?assertEqual({error, truncated}, run(<<"--bnd\r\na: 1\r\n">>)),
    ?assertEqual({error, truncated}, run(<<"--bnd\r\na: 1\r\n\r">>)).

%%%-----------------------------------------------------------------------------
%% VECTORS
%%%-----------------------------------------------------------------------------
vector_chrome_158_empty(_Config) -> vector("chrome_158_empty").

vector_chrome_158_form(_Config) -> vector("chrome_158_form").

vector_curl_8_23_form(_Config) -> vector("curl_8_23_form").

vector_firefox_161_empty(_Config) -> vector("firefox_161_empty").

vector_firefox_161_form(_Config) -> vector("firefox_161_form").

vector_go_1_27_form(_Config) -> vector("go_1_27_form").

%%%-----------------------------------------------------------------------------
%% BINARY COST
%%%-----------------------------------------------------------------------------
-doc """
A 1 MiB file part in 64 KiB inputs, in a fresh process. The body slices stay
alive. A binary that the process holds after a call and a garbage collection
is new when the process did not hold it before the call. A body slice shares
the binary of its input, and a copy does not. Each new binary is smaller
than the delimiter, so the octets of a call do not grow with its input. The
header events are dropped, because the lowercase name of a header is a new
binary that `max_header_size` bounds.
""".
decode_64k_x16_allocates_below_delimiter(_Config) ->
    Boundary = <<"----WebKitFormBoundaryoxzpgIBEWKgvlvmd">>,
    Delimiter = <<"\r\n--", Boundary/binary>>,
    Chunks = chunks(file_part_body(Boundary, 1 bsl 20), 1 bsl 16),
    {Pid, Ref} = spawn_monitor(fun() -> exit({result, measure_calls(Boundary, Chunks)}) end),
    receive
        {'DOWN', Ref, process, Pid, {result, Calls}} ->
            ct:pal("~p inputs, new binaries after each call: ~0p", [length(Calls), Calls]),
            ?assertEqual(length(Chunks), length(Calls)),
            lists:foreach(
                fun({_Reductions, New}) ->
                    ?assert(lists:all(fun(Size) -> Size < byte_size(Delimiter) end, New), New)
                end,
                Calls
            )
    end.

%%%-----------------------------------------------------------------------------
%% ENCODE
%%%-----------------------------------------------------------------------------
close_octets(_Config) ->
    {ok, Close} = nhttp_multipart:close(<<"bnd">>),
    ?assertEqual(<<"\r\n--bnd--\r\n">>, iolist_to_binary(Close)).

close_refuses_boundary(_Config) ->
    lists:foreach(
        fun(Boundary) ->
            ?assertEqual({error, invalid_boundary}, nhttp_multipart:close(Boundary), Boundary)
        end,
        invalid_boundaries()
    ).

-doc """
`bchars` that are not `tchar` need a quoted-string (RFC 9110 Section
5.6.6). No `bchar` needs a quoted-pair.
""".
content_type_quoted_boundary(_Config) ->
    lists:foreach(
        fun(B) ->
            {ok, ContentType} = nhttp_multipart:content_type(<<"mixed">>, B),
            ?assertEqual(<<"multipart/mixed; boundary=\"", B/binary, "\"">>, ContentType),
            ?assertEqual({ok, B}, boundary(ContentType))
        end,
        [<<"a b">>, <<"a(b)">>, <<"a,b">>, <<"a/b:c=d?">>]
    ).

content_type_refuses_boundary(_Config) ->
    lists:foreach(
        fun(Boundary) ->
            ?assertEqual(
                {error, invalid_boundary},
                nhttp_multipart:content_type(<<"mixed">>, Boundary),
                Boundary
            )
        end,
        invalid_boundaries()
    ).

content_type_refuses_subtype(_Config) ->
    lists:foreach(
        fun(Subtype) ->
            ?assertEqual(
                {error, invalid_subtype},
                nhttp_multipart:content_type(Subtype, <<"bnd">>),
                Subtype
            )
        end,
        [<<>>, <<"form-data\r\nX: y">>, <<"form data">>, <<"mixed;a=b">>, <<"a/b">>]
    ).

content_type_token_boundary(_Config) ->
    ?assertEqual(
        {ok, <<"multipart/form-data; boundary=abc">>},
        nhttp_multipart:content_type(<<"form-data">>, <<"abc">>)
    ).

encode_equals_chrome_158_form(_Config) ->
    encode_equals_vector("chrome_158_form", browser_form_parts()).

encode_equals_curl_8_23_form(_Config) ->
    encode_equals_vector("curl_8_23_form", curl_form_parts()).

encode_equals_firefox_161_form(_Config) ->
    encode_equals_vector("firefox_161_form", browser_form_parts()).

encode_iodata_body(_Config) ->
    ?assertEqual(
        <<"--bnd\r\n\r\nabcd\r\n--bnd--\r\n">>,
        encode(<<"bnd">>, [{[], [<<"a">>, [$b, <<"c">>], $d]}])
    ).

encode_no_parts(_Config) ->
    ?assertEqual({error, no_parts}, nhttp_multipart:encode(<<"bnd">>, [])),
    ?assertEqual({error, no_parts}, nhttp_multipart:encoded_size(<<"bnd">>, [])).

encode_one_part(_Config) ->
    ?assertEqual(
        <<"--bnd\r\na: 1\r\n\r\nhello\r\n--bnd--\r\n">>,
        encode(<<"bnd">>, [{[{<<"a">>, <<"1">>}], <<"hello">>}])
    ).

encode_part_without_headers(_Config) ->
    ?assertEqual(
        <<"--bnd\r\n\r\n\r\n--bnd\r\n\r\nx\r\n--bnd--\r\n">>,
        encode(<<"bnd">>, [{[], <<>>}, {[], <<"x">>}])
    ).

encode_refuses_boundary(_Config) ->
    lists:foreach(
        fun(Boundary) ->
            ?assertEqual(
                {error, invalid_boundary},
                nhttp_multipart:encode(Boundary, [{[], <<"x">>}]),
                Boundary
            ),
            ?assertEqual({error, invalid_boundary}, nhttp_multipart:encode(Boundary, []), Boundary)
        end,
        invalid_boundaries()
    ).

encode_refuses_invalid_field(_Config) ->
    Bad = [{<<"a">>, <<"x\r\ny">>}],
    ?assertEqual(
        {error, {invalid_field, invalid_field_value_char, <<"a">>}},
        nhttp_multipart:encode(<<"bnd">>, [{[], <<"ok">>}, {Bad, <<"x">>}])
    ),
    ?assertEqual(
        {error, {invalid_field, invalid_field_value_char, <<"a">>}},
        nhttp_multipart:encoded_size(<<"bnd">>, [{[], 2}, {Bad, 1}])
    ).

-doc """
RFC 2046 Section 5.1.1: the first part starts with `--B`, every later part
with `CRLF--B`, and the body ends with `CRLF--B--`.
""".
encode_two_parts(_Config) ->
    ?assertEqual(
        <<"--bnd\r\na: 1\r\n\r\none\r\n--bnd\r\nb: 2\r\nc: 3\r\n\r\ntwo\r\n--bnd--\r\n">>,
        encode(<<"bnd">>, [
            {[{<<"a">>, <<"1">>}], <<"one">>},
            {[{<<"b">>, <<"2">>}, {<<"c">>, <<"3">>}], <<"two">>}
        ])
    ).

encoded_size_equals_encode(_Config) ->
    lists:foreach(
        fun(Parts) ->
            {ok, Wire} = nhttp_multipart:encode(<<"bnd">>, Parts),
            Sizes = [{Headers, iolist_size(Body)} || {Headers, Body} <- Parts],
            ?assertEqual({ok, iolist_size(Wire)}, nhttp_multipart:encoded_size(<<"bnd">>, Sizes))
        end,
        [
            [{[], <<>>}],
            [{[{<<"a">>, <<"1">>}], <<"hello">>}],
            [{[{<<"a">>, <<>>}], [<<"x">>, "yz"]}, {[], binary:copy(<<"0">>, 5000)}]
        ]
    ).

encoded_size_refuses_boundary(_Config) ->
    lists:foreach(
        fun(Boundary) ->
            ?assertEqual(
                {error, invalid_boundary},
                nhttp_multipart:encoded_size(Boundary, [{[], 1}]),
                Boundary
            ),
            ?assertEqual(
                {error, invalid_boundary}, nhttp_multipart:encoded_size(Boundary, []), Boundary
            )
        end,
        invalid_boundaries()
    ).

new_boundary_is_random_token(_Config) ->
    Boundaries = [nhttp_multipart:new_boundary() || _ <- lists:seq(1, 100)],
    ?assertEqual(100, length(lists:usort(Boundaries))),
    lists:foreach(
        fun(B) ->
            ?assertEqual(32, byte_size(B)),
            ?assert(nhttp_headers:is_token(B), B),
            ?assertEqual(<<>>, <<<<C>> || <<C>> <= B, not is_base64url(C)>>, B),
            {ok, ContentType} = nhttp_multipart:content_type(<<"form-data">>, B),
            ?assertEqual({ok, B}, boundary(ContentType))
        end,
        Boundaries
    ).

part_head_positions(_Config) ->
    Headers = [{<<"a">>, <<"1">>}],
    {ok, First} = nhttp_multipart:part_head(<<"bnd">>, first, Headers),
    {ok, Next} = nhttp_multipart:part_head(<<"bnd">>, next, Headers),
    ?assertEqual(<<"--bnd\r\na: 1\r\n\r\n">>, iolist_to_binary(First)),
    ?assertEqual(<<"\r\n--bnd\r\na: 1\r\n\r\n">>, iolist_to_binary(Next)).

part_head_refuses_boundary(_Config) ->
    lists:foreach(
        fun(Boundary) ->
            ?assertEqual(
                {error, invalid_boundary},
                nhttp_multipart:part_head(Boundary, first, []),
                Boundary
            ),
            ?assertEqual(
                {error, invalid_boundary},
                nhttp_multipart:part_head(Boundary, next, [{<<"a">>, <<"1">>}]),
                Boundary
            )
        end,
        invalid_boundaries()
    ).

%% A part header name is a lowercase token (RFC 9110 Section 5.6.2).
part_head_refuses_name(_Config) ->
    lists:foreach(
        fun({Name, Reason}) ->
            ?assertEqual(
                {error, {invalid_field, Reason, Name}},
                nhttp_multipart:part_head(<<"bnd">>, next, [{<<"ok">>, <<"1">>}, {Name, <<"v">>}]),
                Name
            )
        end,
        [
            {<<>>, empty_field_name},
            {<<"Content-Type">>, uppercase_field_name},
            {<<"a b">>, invalid_field_name_char},
            {<<"a:b">>, invalid_field_name_char},
            {<<"a\"b">>, invalid_field_name_char},
            {<<"a(b">>, invalid_field_name_char},
            {<<"a@b">>, invalid_field_name_char},
            {<<"a\r\nb">>, invalid_field_name_char}
        ]
    ).

-doc """
RFC 9110 Section 5.5: a field value holds no CR, LF, NUL or other control
octet except HTAB, and no SP or HTAB at its edges.
""".
part_head_refuses_value(_Config) ->
    lists:foreach(
        fun({Value, Reason}) ->
            ?assertEqual(
                {error, {invalid_field, Reason, <<"a">>}},
                nhttp_multipart:part_head(<<"bnd">>, first, [{<<"a">>, Value}]),
                Value
            )
        end,
        [
            {<<"x\ry">>, invalid_field_value_char},
            {<<"x\ny">>, invalid_field_value_char},
            {<<"x", 0, "y">>, invalid_field_value_char},
            {<<"x\r\n--bnd">>, invalid_field_value_char},
            {<<" x">>, field_value_edge_whitespace},
            {<<"x\t">>, field_value_edge_whitespace}
        ]
    ).

%%%-----------------------------------------------------------------------------
%% HELPERS
%%%-----------------------------------------------------------------------------
binary_ids() ->
    {binary, Binaries} = process_info(self(), binary),
    [Id || {Id, _Size, _Refs} <- Binaries].

boundary(ContentType) ->
    nhttp_multipart:boundary(ContentType).

browser_form_parts() ->
    [
        field(<<"title">>, <<"hello">>),
        field(<<"a\"b">>, <<"quote">>),
        field(<<"a\\b">>, <<"backslash">>),
        field(<<"a%b">>, <<"percent">>),
        field(<<"a\r\nb">>, <<"crlf">>),
        field(<<"a\nb">>, <<"lf">>),
        field(<<16#C3, 16#B1, "ame">>, nihongo()),
        field(<<"notes">>, <<"line one\r\nline two">>),
        file(<<"f_plain">>, <<"plain.txt">>, <<"plain text\r\n">>),
        file(<<"f_backslash">>, <<"back\\slash.txt">>, <<"backslash\n">>),
        file(<<"f_quote">>, <<"q\"uote.txt">>, <<"quote\n">>),
        file(
            <<"f_utf8">>, <<"na", 16#C3, 16#AF, "ve-", (nihongo())/binary, ".txt">>, <<"utf-8\n">>
        ),
        {form_headers(<<"f_none">>, #{filename => <<>>}), <<>>}
    ].

chunks(<<>>, _Size) ->
    [];
chunks(Body, Size) when byte_size(Body) =< Size ->
    [binary:copy(Body)];
chunks(Body, Size) ->
    <<Chunk:Size/binary, Rest/binary>> = Body,
    [binary:copy(Chunk) | chunks(Rest, Size)].

collapse([{body, A}, {body, B} | Rest]) -> collapse([{body, <<A/binary, B/binary>>} | Rest]);
collapse([Event | Rest]) -> [Event | collapse(Rest)];
collapse([]) -> [].

curl_form_parts() ->
    [
        field(<<"title">>, <<"hello">>),
        field(<<"a\"b">>, <<"quote">>),
        field(<<"a\\b">>, <<"backslash">>),
        file(<<"f_plain">>, <<"plain.txt">>, <<"plain text\r\n">>),
        file(<<"f_backslash">>, <<"back\\slash.txt">>, <<"backslash\n">>),
        file(<<"f_quote">>, <<"q\"uote.txt">>, <<"quote\n">>),
        file(<<"f_utf8">>, <<"na", 16#C3, 16#AF, "ve-", (nihongo())/binary, ".txt">>, <<"utf-8\n">>)
    ].

encode(Boundary, Parts) ->
    {ok, Wire} = nhttp_multipart:encode(Boundary, Parts),
    iolist_to_binary(Wire).

-doc """
The vectors carry `Content-Disposition` and `Content-Type`, and the encoder
writes the names in lowercase. Every other octet must be equal.
""".
encode_equals_vector(Name, Parts) ->
    Dir = filename:join([project_root(), "test", "fixtures", "multipart"]),
    {ok, Terms} = file:consult(filename:join(Dir, Name ++ ".vector")),
    {ok, Body} = file:read_file(filename:join(Dir, Name ++ ".body")),
    {boundary, Boundary} = lists:keyfind(boundary, 1, Terms),
    Lower = lists:foldl(
        fun({From, To}, Acc) -> binary:replace(Acc, From, To, [global]) end,
        Body,
        [
            {<<"\r\nContent-Disposition: ">>, <<"\r\ncontent-disposition: ">>},
            {<<"\r\nContent-Type: ">>, <<"\r\ncontent-type: ">>}
        ]
    ),
    ?assertEqual(Lower, encode(Boundary, Parts)).

feed(Boundary, Chunks, Limits) ->
    {ok, D0} = nhttp_multipart:decoder(Boundary, Limits),
    feed_chunks(Chunks, D0, []).

feed_chunks([], D, Acc) ->
    case nhttp_multipart:finish(D) of
        ok -> {ok, collapse(lists:append(lists:reverse(Acc)))};
        {error, _} = Error -> Error
    end;
feed_chunks([Chunk | Chunks], D, Acc) ->
    case nhttp_multipart:decode(Chunk, D) of
        {ok, Events, D1} ->
            ?assertNot(lists:member({body, <<>>}, Events)),
            feed_chunks(Chunks, D1, [Events | Acc]);
        {error, _} = Error ->
            Error
    end.

field(Name, Value) ->
    {form_headers(Name, #{}), Value}.

file(Name, Filename, Body) ->
    {form_headers(Name, #{filename => Filename, content_type => <<"text/plain">>}), Body}.

file_part_body(Boundary, Size) ->
    Data = rand:bytes_s(Size, rand:seed_s(exsss, {1, 2, 3})),
    {Octets, _} = Data,
    <<
        "--",
        Boundary/binary,
        "\r\n",
        "Content-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n",
        "Content-Type: application/octet-stream\r\n\r\n",
        Octets/binary,
        "\r\n--",
        Boundary/binary,
        "--\r\n"
    >>.

find_project_root(Dir) ->
    case filelib:is_file(filename:join(Dir, "rebar.config")) of
        true ->
            Dir;
        false ->
            case filename:dirname(Dir) of
                Dir -> Dir;
                Parent -> find_project_root(Parent)
            end
    end.

form_headers(Name, Opts) ->
    {ok, Headers} = nhttp_form_data:headers(Name, Opts),
    Headers.

invalid_boundaries() ->
    [<<>>, <<"ab ">>, binary:copy(<<"a">>, 71), <<"a\rb">>, <<"a\r\n--x">>, <<"a\nb">>, <<"a\"b">>].

is_base64url(C) ->
    (C >= $a andalso C =< $z) orelse (C >= $A andalso C =< $Z) orelse
        (C >= $0 andalso C =< $9) orelse C =:= $- orelse C =:= $_.

measure_calls(Boundary, Chunks) ->
    {ok, D0} = nhttp_multipart:decoder(Boundary, #{}),
    measure_calls(Chunks, D0, [], []).

measure_calls([], D, Live, Acc) ->
    ok = nhttp_multipart:finish(D),
    [_ | _] = Live,
    lists:reverse(Acc);
measure_calls([Chunk | Chunks], D, Live, Acc) ->
    true = erlang:garbage_collect(),
    Known = binary_ids(),
    {reductions, R0} = process_info(self(), reductions),
    {ok, Events, D1} = nhttp_multipart:decode(Chunk, D),
    {reductions, R1} = process_info(self(), reductions),
    Slices = [Slice || {body, Slice} <- Events],
    true = erlang:garbage_collect(),
    {binary, After} = process_info(self(), binary),
    New = [Size || {Id, Size, _Refs} <- After, not lists:member(Id, Known)],
    measure_calls(Chunks, D1, [Slices | Live], [{R1 - R0, New} | Acc]).

nihongo() ->
    <<16#E6, 16#97, 16#A5, 16#E6, 16#9C, 16#AC, 16#E8, 16#AA, 16#9E>>.

part(HeaderBlock) ->
    <<"--bnd\r\n", HeaderBlock/binary, "x\r\n--bnd--">>.

project_root() ->
    find_project_root(filename:dirname(code:which(?MODULE))).

run(Body) ->
    run(Body, #{}).

run(Body, Limits) ->
    run(<<"bnd">>, Body, Limits).

-doc """
The result of one input must equal the result of every split in two and of
one octet at a time.
""".
run(Boundary, Body, Limits) ->
    Whole = feed(Boundary, [Body], Limits),
    lists:foreach(
        fun(I) ->
            <<A:I/binary, C/binary>> = Body,
            ?assertEqual(Whole, feed(Boundary, [A, C], Limits), {split, I})
        end,
        lists:seq(0, byte_size(Body))
    ),
    ?assertEqual(Whole, feed(Boundary, [<<O>> || <<O>> <= Body], Limits), bytewise),
    Whole.

vector(Name) ->
    Dir = filename:join([project_root(), "test", "fixtures", "multipart"]),
    {ok, Terms} = file:consult(filename:join(Dir, Name ++ ".vector")),
    {ok, Body} = file:read_file(filename:join(Dir, Name ++ ".body")),
    {source, _} = lists:keyfind(source, 1, Terms),
    {boundary, Boundary} = lists:keyfind(boundary, 1, Terms),
    {events, Events} = lists:keyfind(events, 1, Terms),
    ?assertEqual({ok, Events}, run(Boundary, Body, #{})).
