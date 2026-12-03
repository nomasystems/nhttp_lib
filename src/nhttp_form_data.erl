-module(nhttp_form_data).

-moduledoc """
The `multipart/form-data` rules of RFC 7578 for one part of the body.

`parse_content_disposition/1` reads
`disposition-type *( OWS ";" OWS [ parameter ] )` (RFC 2183 Section 2).
The type and the parameter names are case-insensitive, so the result holds
them in lowercase. Parameter values keep their case. A repeated parameter
keeps every value, in the order of the field.

`part/1` reads the `content-disposition` and the `content-type` fields of
one part. The disposition type is `form-data`, and it has exactly one
`name` parameter (RFC 7578 Section 4.2). A repeated `name` or `filename`
is `duplicate_parameter`, because two recipients can select different
values. A part without a Content-Type is `text/plain` (RFC 7578 Section
4.4). The function ignores every other field (RFC 7578 Section 4.8) and the
`filename*` parameter, which RFC 7578 Section 4.2 forbids.

## The receive rule

A parameter value is a token or a quoted-string. The parser removes the
backslash of each quoted-pair (RFC 822 Section 3.3), and it does no
percent-decoding.

Browsers follow the WHATWG form submission algorithm. It writes `"`, CR and
LF in a name or a filename as `%22`, `%0D` and `%0A`, and it writes `\`
unescaped. This parser keeps `%22`, `%0D` and `%0A` as they are, and it
reads `\` as the start of a quoted-pair. A name or a filename that contains
`\` thus does not read back as the sender wrote it. A value that ends in `\`
loses its closing DQUOTE to the quoted-pair, so `part/1` refuses the field
with `invalid_content_disposition`. No encoding on the sender side can
change this, because the RFC rule and the WHATWG rule disagree on that
octet.

## Difference from the MIME grammar

RFC 2183 takes its parameter grammar from RFC 2045 Section 5.1 and RFC 822
Section 3.3. This module reads the RFC 9110 Section 5.6.6 grammar of
`nhttp_media_type` instead. The two differ in three points:

- A MIME token can hold `{` and `}`. An RFC 9110 token cannot, so a name
  or a value with them must be a quoted-string.
- RFC 2045 allows comments, `(...)`, and white space around `=`. This
  module refuses both.
- RFC 822 limits a quoted-string to US-ASCII. This module accepts octets
  0x80 to 0xFF in it, as RFC 7578 Section 5.1 allows for raw UTF-8.

## The send rule

`headers/2` writes the fields of one part as the WHATWG form submission
algorithm does (WHATWG HTML Section 4.10.22.8). In the name, a CR without an
LF after it and an LF without a CR before it become CRLF. Then, in the name
and the filename, CR becomes `%0D`, LF becomes `%0A` and `"` becomes `%22`.
The function does no other escape, and it never writes `filename*`. A file
part, one with a `filename`, gets a `content-type`, `application/octet-stream`
when the options give none. Another part gets one only when the options give
it (RFC 7578 Section 4.4). The field names are lowercase.

A name or a filename that holds `\` does not read back as the sender wrote
it. The WHATWG rule sends `\` unescaped, and `part/1` reads it as the start
of a quoted-pair, as RFC 822 Section 3.3 requires. Chrome, Firefox and curl
send `\` the same way, so the two ends of this library agree with the
browsers and not with each other on that octet.

## The filename

A `filename` can hold a path. Use only the last path segment of it (RFC
7578 Section 4.2), and never use it as a path on the local file system.
""".

-export([
    headers/2,
    parse_content_disposition/1,
    part/1
]).

-export_type([
    disposition/0,
    form_opts/0,
    part_error/0,
    part_info/0
]).

-type disposition() :: #{type := binary(), params := [{binary(), binary()}]}.

-type form_opts() :: #{filename => binary(), content_type => binary()}.

-type part_info() :: #{name := binary(), filename => binary(), content_type := binary()}.

-type part_error() ::
    missing_content_disposition
    | invalid_content_disposition
    | not_form_data
    | missing_name
    | duplicate_parameter
    | invalid_content_type.

-define(DEFAULT_CONTENT_TYPE, <<"text/plain">>).

-define(FILE_CONTENT_TYPE, <<"application/octet-stream">>).

-define(CRLF_ESCAPED, "%0D%0A").

-doc """
The `content-disposition` field of a part with this name, and its
`content-type` field when one applies. Octets 0x80 to 0xFF stay as they are
(RFC 7578 Section 5.1). A control octet that the escapes do not remove is
`{invalid_field, Reason, FieldName}`.
""".
-spec headers(Name :: binary(), form_opts()) ->
    {ok, nhttp_lib:headers()} | {error, nhttp_multipart:field_error()}.
headers(Name, Opts) ->
    Disposition = disposition(escape(Name, name), Opts),
    Fields = [{<<"content-disposition">>, Disposition} | content_type_field(Opts)],
    case invalid_value(Fields) of
        none -> {ok, Fields};
        Error -> {error, Error}
    end.

-doc "Parse a `Content-Disposition` field value into its normal form.".
-spec parse_content_disposition(binary()) ->
    {ok, disposition()} | {error, invalid_content_disposition}.
parse_content_disposition(Bin) ->
    case nhttp_media_type:parse_token_parameters(Bin) of
        {ok, Type, Params} -> {ok, #{type => Type, params => Params}};
        {error, invalid_token_parameters} -> {error, invalid_content_disposition}
    end.

-doc """
Read the name, the filename and the content type of one part.

The lookup is exact on the lowercase field names, the form that every codec
of this library gives. Two or more `content-disposition` lines are
`invalid_content_disposition`, and two or more `content-type` lines are
`invalid_content_type`. The function returns the `content-type` value as
the field carries it. Give it to `nhttp_media_type:parse/1` to read it.
""".
-spec part(nhttp_lib:headers()) -> {ok, part_info()} | {error, part_error()}.
part(Headers) ->
    maybe
        {ok, Value} ?= content_disposition(Headers),
        {ok, #{type := <<"form-data">>, params := Params}} ?= parse_content_disposition(Value),
        {ok, Info} ?= form_data_params(Params),
        {ok, ContentType} ?= content_type(Headers),
        {ok, Info#{content_type => ContentType}}
    else
        {ok, #{type := _}} -> {error, not_form_data};
        {error, Reason} -> {error, Reason}
    end.

-spec content_disposition(nhttp_lib:headers()) ->
    {ok, binary()} | {error, missing_content_disposition | invalid_content_disposition}.
content_disposition(Headers) ->
    case [Value || {<<"content-disposition">>, Value} <- Headers] of
        [] -> {error, missing_content_disposition};
        [Value] -> {ok, Value};
        [_, _ | _] -> {error, invalid_content_disposition}
    end.

-spec content_type(nhttp_lib:headers()) -> {ok, binary()} | {error, invalid_content_type}.
content_type(Headers) ->
    case [Value || {<<"content-type">>, Value} <- Headers] of
        [] -> {ok, ?DEFAULT_CONTENT_TYPE};
        [Value] -> {ok, Value};
        [_, _ | _] -> {error, invalid_content_type}
    end.

-spec form_data_params([{binary(), binary()}]) ->
    {ok, #{name := binary(), filename => binary()}}
    | {error, missing_name | duplicate_parameter}.
form_data_params(Params) ->
    Names = [Value || {<<"name">>, Value} <- Params],
    Filenames = [Value || {<<"filename">>, Value} <- Params],
    case {Names, Filenames} of
        {[_, _ | _], _} -> {error, duplicate_parameter};
        {_, [_, _ | _]} -> {error, duplicate_parameter};
        {[], _} -> {error, missing_name};
        {[Name], []} -> {ok, #{name => Name}};
        {[Name], [Filename]} -> {ok, #{name => Name, filename => Filename}}
    end.

-spec disposition(binary(), form_opts()) -> binary().
disposition(Name, #{filename := Filename}) ->
    Escaped = escape(Filename, filename),
    <<"form-data; name=\"", Name/binary, "\"; filename=\"", Escaped/binary, "\"">>;
disposition(Name, #{}) ->
    <<"form-data; name=\"", Name/binary, "\"">>.

-spec content_type_field(form_opts()) -> nhttp_lib:headers().
content_type_field(#{content_type := ContentType}) ->
    [{<<"content-type">>, ContentType}];
content_type_field(#{filename := _}) ->
    [{<<"content-type">>, ?FILE_CONTENT_TYPE}];
content_type_field(#{}) ->
    [].

-spec invalid_value(nhttp_lib:headers()) -> none | nhttp_multipart:field_error().
invalid_value([{Field, Value} | Fields]) ->
    case nhttp_headers:validate_field_value(Value) of
        ok -> invalid_value(Fields);
        {error, Reason} -> {invalid_field, Reason, Field}
    end;
invalid_value([]) ->
    none.

-spec escape(binary(), name | filename) -> binary().
escape(Bin, Kind) ->
    case first_special(Bin, 0) of
        none -> Bin;
        Pos -> escape(split(Bin, Pos), Kind, binary:part(Bin, 0, Pos))
    end.

-spec first_special(binary(), non_neg_integer()) -> non_neg_integer() | none.
first_special(<<C, _/binary>>, Pos) when C =:= $"; C =:= $\r; C =:= $\n ->
    Pos;
first_special(<<_, Rest/binary>>, Pos) ->
    first_special(Rest, Pos + 1);
first_special(<<>>, _Pos) ->
    none.

-spec escape(binary(), name | filename, binary()) -> binary().
escape(<<$", Rest/binary>>, Kind, Acc) ->
    escape(Rest, Kind, <<Acc/binary, "%22">>);
escape(<<"\r\n", Rest/binary>>, name, Acc) ->
    escape(Rest, name, <<Acc/binary, ?CRLF_ESCAPED>>);
escape(<<C, Rest/binary>>, name, Acc) when C =:= $\r; C =:= $\n ->
    escape(Rest, name, <<Acc/binary, ?CRLF_ESCAPED>>);
escape(<<$\r, Rest/binary>>, filename, Acc) ->
    escape(Rest, filename, <<Acc/binary, "%0D">>);
escape(<<$\n, Rest/binary>>, filename, Acc) ->
    escape(Rest, filename, <<Acc/binary, "%0A">>);
escape(<<C, Rest/binary>>, Kind, Acc) ->
    escape(Rest, Kind, <<Acc/binary, C>>);
escape(<<>>, _Kind, Acc) ->
    Acc.

-spec split(binary(), non_neg_integer()) -> binary().
split(Bin, Pos) ->
    binary:part(Bin, Pos, byte_size(Bin) - Pos).
