-module(nhttp_h3_frame).

-moduledoc """
HTTP/3 binary frame encoding and decoding.

Implements RFC 9114 Section 7. Each HTTP/3 frame consists of:

    Type (varint) | Length (varint) | Payload (Length bytes)

Unlike HTTP/2's fixed 9-byte header, HTTP/3 uses QUIC variable-length
integers for both type and length fields.

Frame types 0x02, 0x06, 0x08, 0x09 are forbidden in HTTP/3 (reserved
from HTTP/2). Receiving them is a connection error (H3_FRAME_UNEXPECTED).

Unknown frame types in the grease range (0x1f * N + 0x21) must be
silently ignored. All other unknown types must also be ignored per
RFC 9114 Section 9.
""".

%%%-----------------------------------------------------------------------------
%% API EXPORTS
%%%-----------------------------------------------------------------------------
-export([
    cancel_push/1,
    data/1,
    decode/1,
    decode_header/1,
    decode_payload/2,
    goaway/1,
    headers/1,
    max_push_id/1,
    push_promise/2,
    settings/1
]).

%%%-----------------------------------------------------------------------------
%% TYPE EXPORTS
%%%-----------------------------------------------------------------------------
-export_type([
    decode_error/0,
    decode_result/0,
    frame_type/0,
    header_result/0,
    h3_settings/0,
    t/0
]).

%%%-----------------------------------------------------------------------------
%% TYPES
%%%-----------------------------------------------------------------------------
-type t() ::
    {data, binary()}
    | {headers, binary()}
    | {cancel_push, PushId :: non_neg_integer()}
    | {settings, h3_settings()}
    | {push_promise, PushId :: non_neg_integer(), FieldSection :: binary()}
    | {goaway, Id :: non_neg_integer()}
    | {max_push_id, PushId :: non_neg_integer()}
    | {unknown, Type :: non_neg_integer(), Payload :: binary()}.

-type h3_settings() :: #{
    max_field_section_size => non_neg_integer() | infinity,
    qpack_max_table_capacity => non_neg_integer(),
    qpack_blocked_streams => non_neg_integer(),
    enable_connect_protocol => boolean()
}.

-type decode_result() ::
    {ok, t(), Rest :: binary()}
    | {more, pos_integer()}
    | {error, decode_error()}.

-type frame_type() ::
    data
    | headers
    | cancel_push
    | settings
    | push_promise
    | goaway
    | max_push_id
    | {unknown, Type :: non_neg_integer()}.

-type header_result() ::
    {ok, {frame_type(), Length :: non_neg_integer()}, Rest :: binary()}
    | {more, pos_integer()}
    | {error, h3_frame_unexpected}.

-type decode_error() ::
    h3_frame_unexpected
    | h3_frame_error
    | h3_settings_error.

%%%-----------------------------------------------------------------------------
%% FRAME TYPE IDENTIFIERS (RFC 9114 SECTION 7.2)
%%%-----------------------------------------------------------------------------
-define(FRAME_DATA, 16#00).
-define(FRAME_HEADERS, 16#01).
-define(FRAME_CANCEL_PUSH, 16#03).
-define(FRAME_SETTINGS, 16#04).
-define(FRAME_PUSH_PROMISE, 16#05).
-define(FRAME_GOAWAY, 16#07).
-define(FRAME_MAX_PUSH_ID, 16#0D).

%%%-----------------------------------------------------------------------------
%% FORBIDDEN H2 FRAME TYPES (RFC 9114 SECTION 7.2.8)
%%%-----------------------------------------------------------------------------
-define(H2_FRAME_PRIORITY, 16#02).
-define(H2_FRAME_PING, 16#06).
-define(H2_FRAME_WINDOW_UPDATE, 16#08).
-define(H2_FRAME_CONTINUATION, 16#09).

%%%-----------------------------------------------------------------------------
%% H3 SETTINGS IDENTIFIERS (RFC 9114 SECTION 7.2.4.1)
%%%-----------------------------------------------------------------------------
-define(SETTINGS_MAX_FIELD_SECTION_SIZE, 16#06).
-define(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 16#01).
-define(SETTINGS_QPACK_BLOCKED_STREAMS, 16#07).
-define(SETTINGS_ENABLE_CONNECT_PROTOCOL, 16#08).

-define(H2_SETTINGS_ENABLE_PUSH, 16#02).
-define(H2_SETTINGS_MAX_CONCURRENT_STREAMS, 16#03).
-define(H2_SETTINGS_INITIAL_WINDOW_SIZE, 16#04).
-define(H2_SETTINGS_MAX_FRAME_SIZE, 16#05).

%%%-----------------------------------------------------------------------------
%% DECODING
%%%-----------------------------------------------------------------------------
-doc "Decode a single HTTP/3 frame. Returns the unparsed tail on success.".
-spec decode(binary()) -> decode_result().
decode(Bin) ->
    maybe
        {ok, Type, Rest0} ?= varint_decode(Bin),
        {ok, Length, Rest1} ?= varint_decode(Rest0),
        true ?= byte_size(Rest1) >= Length,
        <<Payload:Length/binary, Rest/binary>> = Rest1,
        {ok, FrameType} ?= frame_type(Type),
        {ok, Frame} ?= decode_payload(FrameType, Payload),
        {ok, Frame, Rest}
    else
        {error, incomplete_binary} -> {more, 1};
        false -> {more, 1};
        {error, Reason} -> {error, Reason}
    end.

-doc """
Decode the Type and Length fields of an HTTP/3 frame (RFC 9114 Section 7.1).

`Rest` starts at the first octet of the frame payload. A caller reads the
payload as it arrives, and gives it to `decode_payload/2` when the frame type
needs the whole payload. A type that RFC 9114 Section 7.2.8 reserves from
HTTP/2 is refused here, before any payload octet.
""".
-spec decode_header(binary()) -> header_result().
decode_header(Bin) ->
    maybe
        {ok, Type, Rest0} ?= varint_decode(Bin),
        {ok, Length, Rest} ?= varint_decode(Rest0),
        {ok, FrameType} ?= frame_type(Type),
        {ok, {FrameType, Length}, Rest}
    else
        {error, incomplete_binary} -> {more, 1};
        {error, h3_frame_unexpected} -> {error, h3_frame_unexpected}
    end.

-doc """
Decode the whole payload of a frame whose header `decode_header/1` read.

A payload that holds more or fewer octets than the fields of its frame type is
refused with `h3_frame_error` (RFC 9114 Section 7.1).
""".
-spec decode_payload(frame_type(), binary()) ->
    {ok, t()} | {error, h3_frame_error | h3_settings_error}.
decode_payload(data, Payload) ->
    {ok, {data, Payload}};
decode_payload(headers, Payload) ->
    {ok, {headers, Payload}};
decode_payload(cancel_push, Payload) ->
    case nquic_varint:decode(Payload) of
        {ok, PushId, <<>>} -> {ok, {cancel_push, PushId}};
        {ok, _, _} -> {error, h3_frame_error};
        {error, incomplete_binary} -> {ok, {cancel_push, 0}}
    end;
decode_payload(settings, Payload) ->
    case decode_settings_payload(Payload, #{}) of
        {ok, Settings} -> {ok, {settings, Settings}};
        {error, _} = E -> E
    end;
decode_payload(push_promise, Payload) ->
    case nquic_varint:decode(Payload) of
        {ok, PushId, FieldSection} -> {ok, {push_promise, PushId, FieldSection}};
        {error, incomplete_binary} -> {error, h3_frame_error}
    end;
decode_payload(goaway, Payload) ->
    case nquic_varint:decode(Payload) of
        {ok, Id, <<>>} -> {ok, {goaway, Id}};
        {ok, _, _} -> {error, h3_frame_error};
        {error, incomplete_binary} -> {error, h3_frame_error}
    end;
decode_payload(max_push_id, Payload) ->
    case nquic_varint:decode(Payload) of
        {ok, PushId, <<>>} -> {ok, {max_push_id, PushId}};
        {ok, _, _} -> {error, h3_frame_error};
        {error, incomplete_binary} -> {error, h3_frame_error}
    end;
decode_payload({unknown, Type}, Payload) ->
    {ok, {unknown, Type, Payload}}.

%%%-----------------------------------------------------------------------------
%% ENCODING
%%%-----------------------------------------------------------------------------
-doc "Encode a CANCEL_PUSH frame.".
-spec cancel_push(non_neg_integer()) -> {ok, iodata()}.
cancel_push(PushId) ->
    PushIdBin = nquic_varint:encode(PushId),
    Len = byte_size(PushIdBin),
    TypeBin = nquic_varint:encode(?FRAME_CANCEL_PUSH),
    LenBin = nquic_varint:encode(Len),
    {ok, [TypeBin, LenBin, PushIdBin]}.

-doc "Encode a DATA frame.".
-spec data(iodata()) -> {ok, iodata()}.
data(Payload) ->
    Len = iolist_size(Payload),
    TypeBin = nquic_varint:encode(?FRAME_DATA),
    LenBin = nquic_varint:encode(Len),
    {ok, [TypeBin, LenBin, Payload]}.

-doc "Encode a GOAWAY frame.".
-spec goaway(non_neg_integer()) -> {ok, iodata()}.
goaway(Id) ->
    IdBin = nquic_varint:encode(Id),
    Len = byte_size(IdBin),
    TypeBin = nquic_varint:encode(?FRAME_GOAWAY),
    LenBin = nquic_varint:encode(Len),
    {ok, [TypeBin, LenBin, IdBin]}.

-doc "Encode a HEADERS frame (payload is raw QPACK-encoded bytes).".
-spec headers(iodata()) -> {ok, iodata()}.
headers(FieldSection) ->
    Len = iolist_size(FieldSection),
    TypeBin = nquic_varint:encode(?FRAME_HEADERS),
    LenBin = nquic_varint:encode(Len),
    {ok, [TypeBin, LenBin, FieldSection]}.

-doc "Encode a MAX_PUSH_ID frame.".
-spec max_push_id(non_neg_integer()) -> {ok, iodata()}.
max_push_id(PushId) ->
    PushIdBin = nquic_varint:encode(PushId),
    Len = byte_size(PushIdBin),
    TypeBin = nquic_varint:encode(?FRAME_MAX_PUSH_ID),
    LenBin = nquic_varint:encode(Len),
    {ok, [TypeBin, LenBin, PushIdBin]}.

-doc "Encode a PUSH_PROMISE frame.".
-spec push_promise(non_neg_integer(), iodata()) -> {ok, iodata()}.
push_promise(PushId, FieldSection) ->
    PushIdBin = nquic_varint:encode(PushId),
    Len = byte_size(PushIdBin) + iolist_size(FieldSection),
    TypeBin = nquic_varint:encode(?FRAME_PUSH_PROMISE),
    LenBin = nquic_varint:encode(Len),
    {ok, [TypeBin, LenBin, PushIdBin, FieldSection]}.

-doc "Encode a SETTINGS frame.".
-spec settings(h3_settings()) -> {ok, iodata()}.
settings(Settings) ->
    Payload = encode_settings_payload(Settings),
    Len = iolist_size(Payload),
    TypeBin = nquic_varint:encode(?FRAME_SETTINGS),
    LenBin = nquic_varint:encode(Len),
    {ok, [TypeBin, LenBin, Payload]}.

%%%-----------------------------------------------------------------------------
%% INTERNAL FUNCTIONS
%%%-----------------------------------------------------------------------------
-spec apply_setting(non_neg_integer(), non_neg_integer(), h3_settings()) ->
    {ok, h3_settings()} | {error, decode_error()}.
apply_setting(?SETTINGS_QPACK_MAX_TABLE_CAPACITY, Value, Settings) ->
    {ok, Settings#{qpack_max_table_capacity => Value}};
apply_setting(?H2_SETTINGS_ENABLE_PUSH, _Value, _Settings) ->
    {error, h3_settings_error};
apply_setting(?H2_SETTINGS_MAX_CONCURRENT_STREAMS, _Value, _Settings) ->
    {error, h3_settings_error};
apply_setting(?H2_SETTINGS_INITIAL_WINDOW_SIZE, _Value, _Settings) ->
    {error, h3_settings_error};
apply_setting(?H2_SETTINGS_MAX_FRAME_SIZE, _Value, _Settings) ->
    {error, h3_settings_error};
apply_setting(?SETTINGS_MAX_FIELD_SECTION_SIZE, Value, Settings) ->
    {ok, Settings#{max_field_section_size => Value}};
apply_setting(?SETTINGS_QPACK_BLOCKED_STREAMS, Value, Settings) ->
    {ok, Settings#{qpack_blocked_streams => Value}};
apply_setting(?SETTINGS_ENABLE_CONNECT_PROTOCOL, 0, Settings) ->
    {ok, Settings#{enable_connect_protocol => false}};
apply_setting(?SETTINGS_ENABLE_CONNECT_PROTOCOL, 1, Settings) ->
    {ok, Settings#{enable_connect_protocol => true}};
apply_setting(?SETTINGS_ENABLE_CONNECT_PROTOCOL, _Value, _Settings) ->
    {error, h3_settings_error};
apply_setting(_Id, _Value, Settings) ->
    {ok, Settings}.

-spec frame_type(non_neg_integer()) -> {ok, frame_type()} | {error, h3_frame_unexpected}.
frame_type(?FRAME_DATA) ->
    {ok, data};
frame_type(?FRAME_HEADERS) ->
    {ok, headers};
frame_type(?FRAME_CANCEL_PUSH) ->
    {ok, cancel_push};
frame_type(?FRAME_SETTINGS) ->
    {ok, settings};
frame_type(?FRAME_PUSH_PROMISE) ->
    {ok, push_promise};
frame_type(?FRAME_GOAWAY) ->
    {ok, goaway};
frame_type(?FRAME_MAX_PUSH_ID) ->
    {ok, max_push_id};
frame_type(Type) when
    Type =:= ?H2_FRAME_PRIORITY;
    Type =:= ?H2_FRAME_PING;
    Type =:= ?H2_FRAME_WINDOW_UPDATE;
    Type =:= ?H2_FRAME_CONTINUATION
->
    {error, h3_frame_unexpected};
frame_type(Type) ->
    {ok, {unknown, Type}}.

-spec decode_settings_payload(binary(), h3_settings()) ->
    {ok, h3_settings()} | {error, decode_error()}.
decode_settings_payload(<<>>, Settings) ->
    {ok, Settings};
decode_settings_payload(Bin, Settings) ->
    maybe
        {ok, Id, Rest0} ?= nquic_varint:decode(Bin),
        {ok, Value, Rest1} ?= nquic_varint:decode(Rest0),
        {ok, Settings1} ?= apply_setting(Id, Value, Settings),
        decode_settings_payload(Rest1, Settings1)
    else
        {error, incomplete_binary} -> {error, h3_frame_error};
        {error, h3_settings_error} = SettingsError -> SettingsError
    end.

-spec encode_setting(atom(), non_neg_integer() | boolean() | infinity, iodata()) -> iodata().
encode_setting(qpack_max_table_capacity, Value, Acc) ->
    Id = nquic_varint:encode(?SETTINGS_QPACK_MAX_TABLE_CAPACITY),
    Val = nquic_varint:encode(Value),
    [Id, Val | Acc];
encode_setting(max_field_section_size, infinity, Acc) ->
    Acc;
encode_setting(max_field_section_size, Value, Acc) ->
    Id = nquic_varint:encode(?SETTINGS_MAX_FIELD_SECTION_SIZE),
    Val = nquic_varint:encode(Value),
    [Id, Val | Acc];
encode_setting(qpack_blocked_streams, Value, Acc) ->
    Id = nquic_varint:encode(?SETTINGS_QPACK_BLOCKED_STREAMS),
    Val = nquic_varint:encode(Value),
    [Id, Val | Acc];
encode_setting(enable_connect_protocol, true, Acc) ->
    Id = nquic_varint:encode(?SETTINGS_ENABLE_CONNECT_PROTOCOL),
    Val = nquic_varint:encode(1),
    [Id, Val | Acc];
encode_setting(enable_connect_protocol, false, Acc) ->
    Id = nquic_varint:encode(?SETTINGS_ENABLE_CONNECT_PROTOCOL),
    Val = nquic_varint:encode(0),
    [Id, Val | Acc];
encode_setting(_, _, Acc) ->
    Acc.

-spec encode_settings_payload(h3_settings()) -> iodata().
encode_settings_payload(Settings) ->
    maps:fold(fun encode_setting/3, [], Settings).

-spec varint_decode(binary()) -> {ok, non_neg_integer(), binary()} | {error, incomplete_binary}.
varint_decode(Bin) ->
    nquic_varint:decode(Bin).
