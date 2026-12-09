# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `nhttp_h3:buffered/2` returns the octets of a stream that the codec holds.
  The count is a partial frame header, a partial stream type, or a partial
  HEADERS, PUSH_PROMISE or control frame.
- `nhttp_h3:stream_ignored/2` names a unidirectional stream that the codec
  ignores: an unknown or reserved stream type, or a push stream on a client.
  The caller can stop it (RFC 9114 Section 6.2.3).
- `nhttp_h3_frame:decode_header/1` decodes the Type and Length fields of a
  frame. `nhttp_h3_frame:decode_payload/2` decodes the payload of a frame
  whose header was read.

### Changed

- Requires nquic 1.3.0
- `nhttp_h3:recv/4` gives the payload of a DATA frame as it arrives. One DATA
  frame can give several `data` events. The event type does not change. A
  `data` event holds a sub-binary of the data given to `recv/4`.
- `nhttp_h3:recv/4` checks the frame type against the stream type when the
  frame header arrives, before any payload octet.

### Fixed

- `nhttp_h3` buffered a DATA frame and a frame of an unknown type until the
  whole frame arrived, with no bound, and copied the buffer on each new
  piece. DATA payload now goes to the caller as it arrives, and the payload
  of an unknown frame type is skipped (RFC 9114 Section 9).
- A HEADERS or PUSH_PROMISE frame above the local `max_field_section_size`,
  or above 65536 octets when it is `infinity`, is a stream error of type
  `h3_message_error` (RFC 9114 Section 10.5.1). A SETTINGS frame above 65536
  octets is a connection error of type `h3_excessive_load`. A GOAWAY,
  MAX_PUSH_ID or CANCEL_PUSH frame with a payload above 8 octets is a
  connection error of type `h3_frame_error` (RFC 9114 Section 7.1). Each
  error comes when the frame header arrives.
- A stream that ends inside a frame is a connection error of type
  `h3_frame_error` (RFC 9114 Section 7.1). It gave no error before.
- A `content-length` mismatch is found on the DATA piece that crosses the
  length, not at the end of the DATA frame.

## [2.2.0]

### Added

- `nhttp_multipart:boundary/1` reads the boundary from a `multipart/*`
  `Content-Type` field value (RFC 2046 Section 5.1.1). It refuses a missing,
  a repeated and an invalid boundary, and a boundary whose quoted-string
  holds a quoted-pair.
- `nhttp_form_data:parse_content_disposition/1` parses a
  `Content-Disposition` field value (RFC 2183 Section 2).
  `nhttp_form_data:part/1` reads the name, the filename and the content
  type of one `multipart/form-data` part (RFC 7578). It refuses a repeated
  `name` or `filename` parameter. It refuses a part with `filename*` and no
  `filename` with `extended_filename`, and it ignores `filename*` when
  `filename` is present.
- `nhttp_multipart:decoder/2`, `decode/2` and `finish/1` decode a `multipart/*`
  body incrementally (RFC 2046 Section 5.1.1). A body event above 64 octets
  is a sub-binary of the input, so the decoder does not copy a large body.
  The decoder accepts transport padding. It refuses a bare LF, `LF--B`
  without a CR before it, a delimiter that is the prefix of a line, and
  octets other than padding and CRLF after the close-delimiter. A body is
  valid only when `finish/1` returns `ok`. The decoder takes the limits
  `max_header_size`, `max_headers_count` and `max_parts`, and `decoder/2`
  refuses an unknown key or an invalid value with `{invalid_limit, Key}`.
- `nhttp_multipart:encode/2` writes a `multipart/*` body (RFC 2046 Section
  5.1.1). `part_head/3` and `close/1` write the octets around each body for a
  caller that sends the bodies itself, and `encoded_size/2` gives the size of
  the body for a `Content-Length`. The encoder refuses a part header name that
  is not a lowercase token, a value that holds a control octet, and a
  boundary that `boundary/1` refuses. An empty list of parts is `no_parts`.
  `new_boundary/0` gives 32 random token octets, and `content_type/2` gives
  the `Content-Type` field value. It refuses a subtype that is not a token.
- `nhttp_form_data:headers/2` writes the `content-disposition` and the
  `content-type` fields of one part with the escapes of the WHATWG form
  submission algorithm. CR, LF and `"` in a name or a filename become `%0D`,
  `%0A` and `%22`. A name or a filename that holds `\` does not read back
  through `part/1` as it was sent.

## [2.1.1]

### Changed

- `nhttp_compress:should_compress/3,4` matches the media type without
  allocation, about 10 times faster per call. It removes only SP and HTAB
  around the media type (RFC 9110 Section 5.6.3), so a `Content-Type` that
  ends in CR, LF, VT or FF no longer matches.

## [2.1.0]

### Added

- `nhttp_headers:get_exact/2,3`, a case-sensitive `get/2,3` for lists
  with lowercase names.
- The QUERY method (RFC 10008) on HTTP/1.1, HTTP/2 and HTTP/3.
  `t:nhttp_lib:method/0` holds `query`, and `nhttp_lib:decode_method/1` and
  `nhttp_lib:encode_method/1` map it to and from `QUERY`.
  `nhttp_lib:is_safe/1` and `nhttp_lib:is_idempotent/1` give the method
  properties, `nhttp_media_type` parses `Content-Type`, and
  `nhttp_accept_query` encodes and parses the `Accept-Query` field.

### Changed

- `nhttp_lib:decode_method/1`, `nhttp_h1`, `nhttp_h2` and `nhttp_h3` return
  `query` for the method `QUERY`. They returned `<<"QUERY">>`. A clause
  that matches `<<"QUERY">>` no longer matches. A function with one clause
  per method atom and a `when is_binary(M)` fallback raises
  `function_clause` on `query`.

### Fixed

- `nhttp_h2:recv/2` answers a connection preface out of place with a
  PROTOCOL_ERROR connection error. A second preface on a server and any
  preface on a client raised `function_clause`.
- `nhttp_h2:recv/2` requires a SETTINGS frame without ACK as the first
  frame of the peer preface, after the client magic on a server and from
  the start on a client (RFC 9113 Section 3.4). Any other frame is a
  PROTOCOL_ERROR connection error. The connection leaves the preface on
  that SETTINGS frame only.
- `nhttp_h2:peer_settings/1` starts at the RFC 9113 Section 6.5.2 initial
  values. `max_concurrent_streams` and `max_header_list_size` are
  `infinity` until the peer sends them. Without
  SETTINGS_MAX_CONCURRENT_STREAMS from the peer, `open_stream/1` refused
  the 101st stream. The default send queue bound is a quarter of the value that the peer
  sent, and `infinity` before that value arrives. `max_send_buffer` still
  bounds the octets.
- `nhttp_h2:recv/2` ignores WINDOW_UPDATE and RST_STREAM on a stream that it
  reset for a malformed request (RFC 9113 Section 5.1). They were a
  PROTOCOL_ERROR connection error.
- `nhttp_h2:recv/2` keeps the HPACK state of a malformed field section (RFC
  9113 Section 4.3). A later section that indexed it was a COMPRESSION_ERROR
  connection error.

## [2.0.0]

### Added

- `nhttp_ws_frame:validate_close/2` and `validate_message/1`: the RFC 6455
  §7.4 and §5.5 checks for a CLOSE code and reason and for a control
  frame payload. The decoder and the session API share them.
- `nhttp_ws:send_error/0` and `nhttp_ws:close_error/0`.

### Changed

- `nhttp_ws:send/2,3` and `send_async/2` refuse CLOSE frames with
  `{error, close_not_allowed}` and oversize PING or PONG payloads with
  `{error, control_frame_too_large}`.
- `nhttp_ws:close/3,4` return `{error, close_error()}` for a code an
  endpoint must not send, a reason over 123 bytes, or a reason that is
  not UTF-8.
- `nhttp_ws:ws_close_opts/0` takes no keys. `force` and `timeout` were
  never read.
- `nhttp_ws:send_async/2` documents what it does: the connection process
  writes and replies. No path returned `would_block`.
- Every `exit` of the session call other than a timeout maps to
  `{error, gone}`.

### Removed

- `nhttp_ws:new_session/5` and the direct socket write. A frame written
  from the caller can follow the CLOSE the connection sent (§5.5.1).

## [1.3.1]

### Fixed

- `nhttp_h2:recv/2` discards a frame on a closed stream only when this
  endpoint sent the RST_STREAM. DATA on a stream that the peer reset or
  that both sides ended is a STREAM_CLOSED stream error (RFC 9113 Section
  5.1). 1.3.0 discarded all of them, and h2spec 5.1 failed.
- `nhttp_h2:recv/2` discards HEADERS and CONTINUATION on a stream that
  this endpoint reset, after it updates the HPACK decoder. Before, the
  client answered a late response to a cancelled request with a
  PROTOCOL_ERROR connection error.
- `nhttp_h2:recv/2` keeps the HPACK decoder state of a refused HEADERS
  frame. Before, a refused field section that inserted into the dynamic
  table desynchronised the decoder.
- `nhttp_h2:recv/2` records a refused stream as opened. A HEADERS frame
  with a lower stream id after it is a PROTOCOL_ERROR connection error
  (RFC 9113 Section 5.1.1).

## [1.3.0]

### Added

- `nhttp_sock:connect_opts()` accepts `supported_groups`. It sets the key
  exchange groups that a TLS client offers, in order of preference. The OTP
  29 default offers only an `x25519mlkem768` key share. A server without
  ML-KEM then sends a HelloRetryRequest. If the server sends no
  change_cipher_spec after it, the OTP client stops the handshake with
  `unexpected_message`.
- `nhttp_ws:feed/2`, a streaming WebSocket decoder that keeps the unfinished
  frame. It reads each byte once, where `decode_with_state/2` is quadratic in
  the number of reads per frame. An error also returns the messages decoded
  before it.
- `nhttp_ws_frame:decode_header/3`, `unmask_from/3` and
  `validate_control_header/3`.
- `nhttp_ws:frame_pending/1`. It tells if a `feed/2` decoder holds part of a
  frame.
- `nhttp_ws:new_session/5`, an HTTP/1.1 session that holds the socket.

### Changed

- `nhttp_ws:send/2,3` and `send_async/2` on a session from `new_session/5`
  write to the socket from the caller, not through the connection process.

### Deprecated

- `nhttp_ws:decode_with_state/2`. Use `nhttp_ws:feed/2`.

### Fixed

- `nhttp_ws_frame:decode_raw/2,3` and `nhttp_ws:decode_with_state/2` refuse a
  64 bit payload length with the most significant bit set (RFC 6455 §5.2) at
  the header, with `{error, decode_failed}`. Before, they returned `{more, N}`
  until the whole frame arrived.
- `nhttp_h2:recv/2` counts DATA padding against the receive windows and
  credits it back (RFC 9113 Section 6.1). Before, the padding leaked from
  the peer send window, and a peer that pads every response, such as FCM,
  stalled the connection.
- `nhttp_h2:recv/2` discards DATA on a closed stream (RFC 9113 Section 5.1).
  Before, a late response to a cancelled request closed the connection.
- `nhttp_h2:recv/2` credits back the connection window of DATA that no
  stream takes (RFC 9113 Section 6.9). Before, each such frame shrank the
  peer window for good.

## [1.2.1]

### Fixed

- The request validation in `nhttp_msg` typed its state as `map()`, so a
  type checker could not prove that the returned headers are a list. The
  state now has a precise type

### Changed

- Requires nquic 1.1.0

## [1.2.0]

### Fixed

- The HPACK dynamic table state grew without bound on a long-lived
  connection. An eviction removed the entry from `entries` and left its
  keys in `full_index` and `name_index`, so the two indexes held one key
  for every distinct header that the connection ever inserted. An eviction
  now removes the keys that bind to the evicted sequence. A key that a
  later insertion of the same header or the same name rebound to a newer
  sequence survives the eviction of the older entry.
- `nhttp_h2:send_data/4` held back an empty payload with `fin` at a send
  window of zero. The stream never closed, and the caller waited for
  credit that no frame consumes. The empty END_STREAM frame is now sent at
  any window value (RFC 9113 Section 6.9.1)
- A SETTINGS_INITIAL_WINDOW_SIZE change that took a stream send window
  past 2^31-1 was applied without a bound test. The change is now a
  connection error of type FLOW_CONTROL_ERROR (RFC 9113 Section 6.9.2)
- A SETTINGS frame with a positive SETTINGS_INITIAL_WINDOW_SIZE delta
  reported one synthetic `window_update` event per stream. The codec
  adjusts every stream window itself and reports `{settings, _}` only. A
  `window_update` event now mirrors one WINDOW_UPDATE frame from the peer
- `nhttp_h2:send_window_update/3` tested the increment against 2^31-1 and
  not the sum. An increment that takes the local receive window past the
  bound is now refused as `{recv_window_overflow, Target}` and nothing is
  sent (RFC 9113 Section 6.9.1)
- `nhttp_h2:send_window_update/3` answered a stream error for a stream
  that the codec no longer tracks. That stream closed, so the call now
  answers `{ok, Conn, []}` and sends nothing
- A client ignored a WINDOW_UPDATE frame on an idle stream. It is now a
  connection error of type PROTOCOL_ERROR, as it already was for a server
  (RFC 9113 Section 5.1)
- `nhttp_h2:open_stream/1` advanced `next_stream_id` past 2^31-1, and the
  frame encoder then truncated the identifier to 31 bits. The call now
  answers `{error, stream_ids_exhausted}` and the caller must open a new
  connection (RFC 9113 Section 5.1.1)
- `nhttp_h2:send_data/4` emitted one DATA frame per call, so a body above
  the peer `SETTINGS_MAX_FRAME_SIZE` came back as `{partial, ...}` on a
  connection with credit to spare. The call now emits every frame that
  the connection window, the stream window and the peer max frame size
  allow, with END_STREAM on the last frame of a complete body only. A
  `{partial, ...}` return now means that the credit ran out. The frames
  share the octets of the body, and the remainder is a copy when the body
  is more than four times its size (RFC 9113 Section 4.2)

### Added

- `nhttp_error:goaway/2` with a binary second argument and
  `nhttp_error:goaway/3` carry the debug data of a GOAWAY frame as
  `debug_data` on the error map. `nhttp_error:normalize/1` routes
  `{goaway, Code, DebugData}` and `{goaway, Code, DebugData, retryable}`
  to them
- `nhttp_h2:connection_send_window/1` reads the connection send window
- `nhttp_h2:stream_send_window/2` reads the send window of one stream
- `nhttp_h2:peer_settings/1` reads the settings the peer sent, merged over
  the defaults
- `nhttp_hpack:new/2` takes an indexing policy of type
  `t:nhttp_hpack:index_policy/0`. A field name in `no_index` encodes as a
  literal without indexing (RFC 7541 Section 6.2.2) and a name in
  `never_index` as a literal never indexed (RFC 7541 Section 6.2.3). Neither
  enters the dynamic table, and both keep a static name reference. The
  default of `new/0` and `new/1` is the empty policy, which changes no byte
  of output
- `hpack_index_policy` on `t:nhttp_h2:settings/0` carries the policy to the
  HPACK encoder of the connection. It has no wire representation
- `nhttp_hpack:table_entries/1`, `nhttp_h2:encoder_table_entries/1` and
  `nhttp_h2:encoder_table_size/1` read the live entry count and the octets
  of the encoder dynamic table
- An opt-in send queue in `nhttp_h2`. With `send_queue => true`,
  `send_data/4` holds what the credit cannot take and answers
  `{queued, Conn, Frames, Buffered}`, and `recv/2` drains it round-robin
  as credit arrives, with a `{data_sent, StreamId, Bytes, Fin}` event per
  stream. `max_send_buffer` and `max_queued_streams` bound the queue and
  refuse an offer as `{error, send_buffer_full}`. `send_headers/4` on a
  stream with queued octets answers `{error, {data_pending, StreamId}}`.
  `send_buffer_bytes/1,2` and `queued_streams/1` read the queue. Without
  the key nothing changes

### Changed

- `t:nhttp_h2:send_result/0` no longer carries the `{ok, conn()}` arm,
  which no function returned. `nhttp_h2:send_headers/4` carries its own
  spec of `{ok, conn(), iodata()} | {error, send_error()}`
- Support partial UTF for WS compliance

### Performance

- Header operations optimized

## [1.1.1]

### Fixed

- A release started with `-mode embedded` failed to boot. The `-on_load`
  functions of `nhttp_cookie` and `nhttp_h1` called `nhttp_headers`, which
  the boot loader reaches later in alphabetical order, so the call raised
  `undef` and `kernel` did not start. Both modules now compile their own
  patterns from the octet sets in `src/nhttp_ascii.hrl` and call nothing
  outside kernel and stdlib

### Added

- `test/nhttp_load_SUITE` holds the module load contract: no `-on_load`
  function of this application calls another module of this application

## [1.1.0] - 2026-09-10

### Added

- `nhttp_h1:prepare_headers/1` validates a header list once and returns a
  block that `encode_request/2` and `encode_response/2` reuse
- `nhttp_h1:encode_trailers/1` and `nhttp_h1:encode_response_head/4`
- `nhttp_h2:stream_stats/1` reports the active, peer-opened, and peer-reset
  stream counts
- `max_reset_streams` and `max_continuation_frames` in `t:nhttp_h2:settings/0`.
  Both are local bounds and go on no wire. `max_continuation_frames` defaults
  to a value derived from `max_header_list_size`
- `t:nhttp_ws_frame:frame_limits/0` and the capped arities
  `nhttp_ws_frame:decode/2`, `decode_raw/3`, and `decode_unmasked/2`
- `nhttp_headers:validate_field_name/1`, `validate_field_value/1`,
  `lower_field_name/1`, `name_eq/2`, `is_token/1`, and `is_tchar/1`

### Changed

- `nhttp_h1:encode_request/1,2` and `nhttp_h1:encode_response/1,2` return
  `{ok, iolist()} | {error, t:nhttp_h1:encode_error/0}`. They returned
  `iolist()` before
- `nhttp_cookie:encode_cookie/1` and `nhttp_cookie:encode_set_cookie/1` return
  `{ok, binary()} | {error, _}`, and the error names the class of the
  violation
- `nhttp_msg:build_response/2` returns
  `{ok, response()} | {error, invalid_status | missing_status}`
- `nhttp_hpack:decode/2,3` answers `{invalid_field, Reason, State}`, a shape
  apart from the `{error, Reason}` of a decompression failure. `State` carries
  every dynamic table update that the block asks for (RFC 9113 Section 4.3)
- `nhttp_h1` and `nhttp_cookie` scan with patterns that `-on_load` compiles
  into `persistent_term`, and the encode and parse paths build no intermediate
  binary

### Security

- Refuse a field name that is not a token, and a field value that carries CR,
  LF, NUL, another control byte, or `0x7F`, at the HTTP/1.1 encoder. The
  message is refused whole (RFC 9110 Sections 5.5 and 5.6.2, RFC 9112 Section
  11.1). Response splitting and request smuggling (CVE-2020-11709,
  CVE-2023-26130, CVE-2025-0825, CVE-2026-21428, CVE-2026-45372)
- Validate a cookie name, a cookie value, a `Path`, and a `Domain` against the
  RFC 6265 Section 4.1.1 grammar on encode. No value is stripped, quoted, or
  truncated (CVE-2020-11709, CVE-2023-26130, CVE-2025-0825, CVE-2026-21428,
  CVE-2026-45372)
- Read every literal field name and every literal field value in the HPACK and
  the QPACK decoder. An uppercase name, an invalid octet, an interior colon, or
  a value with leading or trailing whitespace is a stream error of type
  PROTOCOL_ERROR on HTTP/2 and H3_MESSAGE_ERROR on HTTP/3 (RFC 9113 Section
  8.2.1, RFC 9114 Section 4.1.2)
- Combine every `Transfer-Encoding` field line into one coding list, and accept
  the message only when that list holds `chunked` once, as the final coding
  (RFC 9112 Sections 6.1 and 6.3). Refuse a chunk that does not end with CRLF
  as `incomplete_chunk`, and refuse a `Content-Length` value that is not a run
  of digits (CVE-2026-34441, CVE-2026-45352, CVE-2026-46527)
- Refuse a declared WebSocket payload length above `max_frame_size` as
  `{error, {frame_too_large, DeclaredLength}}`, before the payload is buffered
  (RFC 6455 Section 10.4). `nhttp_ws` caps at its maximum message size
  (CVE-2025-46728, CVE-2025-53629)
- Refuse a byte that follows a complete gzip or deflate stream as
  `{error, trailing_data}` (CVE-2026-22776, CVE-2026-28435)
- Count the streams that the peer opens and resets, and fail the connection
  with ENHANCE_YOUR_CALM above `max_reset_streams` (CVE-2023-44487). Bound the
  number of CONTINUATION frames in one field block (CVE-2026-29076)
- `nhttp_msg:build_response/2` never raises on peer input. A missing or
  malformed `:status` is a stream error (CVE-2026-31870)

## [1.0.5] - 2026-08-21

### Added

- `certs_keys` client TLS option in `nhttp_sock:build_client_ssl_opts/1` and
  `t:nhttp_sock:connect_opts/0`, forwarding in-memory client certificates for
  mutual TLS (mTLS) without writing cert/key to disk

## [1.0.4] - 2026-08-20

### Added

- `nhttp_h1:encode_response/2` takes `t:nhttp_h1:enc_opts/0`.
  `#{content_length => omit}` suppresses the automatic `Content-Length`
  field. A server that answers a `CONNECT` request with a 2xx status uses
  it, because RFC 9110 Section 8.6 forbids the field there and the response
  map carries no request method

### Fixed

- `nhttp_h1:encode_response/1` emits `Content-Length: 0` on a response with
  an empty body. The call omitted the field before, so a client on a
  persistent connection read the next response as content
- `nhttp_h1:encode_response/1` emits no `Content-Length` at a 1xx, 204, or
  304 status (RFC 9110 Section 8.6). At 304 the field is valid only at the
  length that a 200 response carries, which the encoder cannot compute, so a
  caller that knows the value supplies it in the header list

## [1.0.3] - 2026-08-10

### Added

- `nhttp_ws_frame:scan_utf8/1` and `nhttp_ws_frame:scan_utf8/2` scan a run
  of text for UTF-8 validity and return the trailing bytes that do not yet
  form a character

### Changed

- `nhttp_ws:decode_with_state/2` returns `{continue, Rest, Decoder}` when it
  consumes a non-final fragment. The call returned `{more, 1, Decoder}`
  before, which hid the fact that the frame was consumed

### Fixed

- Return the unconsumed rest of the buffer after a WebSocket fragment. A
  caller that kept the whole buffer decoded the same fragment again and
  failed with `expected_continuation`
- Validate a fragmented text message as UTF-8 (RFC 6455 §5.6) per fragment,
  with the character that spans two frames carried across. A message that
  ends with a truncated character is refused as `invalid_utf8`

## [1.0.2] - 2026-06-12

### Changed

- Listen sockets set `{send_timeout_close, true}` so a send that hits
  `send_timeout` closes the socket instead of leaving it half-dead

### Fixed

- Reject an incomplete HTTP/1.1 request head as `header_too_large` once
  the buffered input exceeds `max_header_size` plus an 8 KiB
  request-line allowance, bounding both memory and the repeated rescan
  of the unparsed tail
- Apply the same `max_header_size` budget to incomplete chunked trailer
  sections
- Reject chunk-size lines longer than 1 KiB as `invalid_chunk_size`

## [1.0.1] - 2026-06-09

### Fixed

- Reject control characters in HTTP/1.1 header field values (RFC 9110)
- Reject whitespace in the HTTP/1.1 request-target (RFC 9112)

## [1.0.0] - 2026-04-20

Initial public release.

### Added

- HTTP/1.1 request and response codec (RFC 9110, RFC 9112)
- HTTP/2 connection and stream state machine (RFC 9113)
- HTTP/3 connection state machine, QUIC transport agnostic (RFC 9114)
- HPACK header compression (RFC 7541)
- QPACK header compression (RFC 9204)
- WebSocket frame codec (RFC 6455)
- Cookie parsing and encoding (RFC 6265)
- Content compression (gzip, deflate)
- Unified TCP/SSL socket abstraction with ALPN negotiation
- Sans-io design: pure functional state machines, no process spawning
- Property-based test suites backed by triq
- RFC 9110 and RFC 9112 compliance test suites
