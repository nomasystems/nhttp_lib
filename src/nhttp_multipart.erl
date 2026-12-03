-module(nhttp_multipart).

-moduledoc """
The `multipart/*` media types (RFC 2046 Section 5.1), for every subtype.

`boundary/1` reads the `boundary` parameter of a parsed media type. The
parameter is required. Its value is 1 to 70 `bchars`, and the last octet is
not a space (RFC 2046 Section 5.1.1):

```
bchars := DIGIT / ALPHA / "'" / "(" / ")" / "+" / "_" / "," / "-" /
          "." / "/" / ":" / "=" / "?" / " "
```

A media type with two `boundary` parameters is `invalid_boundary`, because
two recipients can select different values.
""".

-export([boundary/1]).

-export_type([boundary_error/0]).

-type boundary_error() :: not_multipart | missing_boundary | invalid_boundary.

-define(MAX_BOUNDARY_SIZE, 70).

-define(IS_BCHAR(C),
    ((C >= $0 andalso C =< $9) orelse
        (C >= $a andalso C =< $z) orelse
        (C >= $A andalso C =< $Z) orelse
        C =:= $' orelse C =:= $( orelse C =:= $) orelse C =:= $+ orelse
        C =:= $_ orelse C =:= $, orelse C =:= $- orelse C =:= $. orelse
        C =:= $/ orelse C =:= $: orelse C =:= $= orelse C =:= $? orelse
        C =:= $\s)
).

-doc """
Read the boundary of a `multipart/*` media type.

Give the result of `nhttp_media_type:parse/1` or
`nhttp_media_type:content_type/1`. The boundary keeps its case.
""".
-spec boundary(nhttp_media_type:media_type()) -> {ok, binary()} | {error, boundary_error()}.
boundary(#{type := <<"multipart">>, params := Params}) ->
    case [Value || {<<"boundary">>, Value} <- Params] of
        [] -> {error, missing_boundary};
        [Value] -> valid_boundary(Value);
        [_, _ | _] -> {error, invalid_boundary}
    end;
boundary(#{type := _}) ->
    {error, not_multipart}.

-spec valid_boundary(binary()) -> {ok, binary()} | {error, invalid_boundary}.
valid_boundary(Value) when
    byte_size(Value) >= 1,
    byte_size(Value) =< ?MAX_BOUNDARY_SIZE,
    binary_part(Value, byte_size(Value) - 1, 1) =/= <<$\s>>
->
    bchars(Value, Value);
valid_boundary(_Value) ->
    {error, invalid_boundary}.

-spec bchars(binary(), binary()) -> {ok, binary()} | {error, invalid_boundary}.
bchars(<<C, Rest/binary>>, Value) when ?IS_BCHAR(C) ->
    bchars(Rest, Value);
bchars(<<>>, Value) ->
    {ok, Value};
bchars(_Rest, _Value) ->
    {error, invalid_boundary}.
