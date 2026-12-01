## TLS diagnostic descriptions. I/O retains its allocation-free integer result.
import zal_net/errors as neterrors
import zal_net/net/failure
import zal_tls/wire/consts

const
  TlsErrorBase* = -200_000
  TlsAlertBase* = -201_000
  TlsFailed* = TlsAlertBase     ## TlsFailed - alert: handshake or record failure
  TlsEof* = TlsErrorBase - 1    ## the peer closed during the handshake
  TlsTruncated* = TlsErrorBase - 2 ## transport ended without close_notify
  TlsEarlyNotSent* = TlsErrorBase - 3
    ## Connected, but rejected 0-RTT was not replayed because the negotiated
    ## application protocol differs from the ticket's protocol.
  TlsEchRejected* = TlsErrorBase - 4
    ## Authenticated ECH rejection by the public-name server. Retry configs
    ## remain available through echRetryConfigs until close. A received
    ## ech_required alert instead returns TlsFailed - alEchRequired.
  TlsClosed* = TlsErrorBase - 5
    ## A send after shutdownWrite. Its own code: a broken pipe from the
    ## socket (-EPIPE) is a failure of the stream, this is not.
  KtlsBusy* = -16
    ## -EBUSY from `useKtls`: a write or a control record is still under
    ## way, a reply is owed, or the stream is closed for writing. The stream
    ## stays in user space.

proc tlsAlert*(code: int): int =
  if code <= TlsFailed and code > TlsFailed - 256:
    result = TlsFailed - code
  else:
    result = 0

proc describe*(code: int): string =
  let alert = tlsAlert(code)
  if code <= TlsFailed and code > TlsFailed - 256:
    let name = alertName(alert)
    return if name.len > 0: "TLS alert " & $alert & " (" & name & ")" else: "TLS alert " & $alert
  case code
  of TlsEof: result = "peer closed during TLS handshake"
  of TlsTruncated: result = "TLS transport ended without close_notify"
  of TlsEarlyNotSent: result = "TLS early data was not sent"
  of TlsEchRejected: result = "TLS encrypted ClientHello rejected"
  of TlsClosed: result = "TLS stream is closed for writing"
  else: result = neterrors.describe(code)

proc errorKind*(code: int): ErrorCode =
  if code == TlsClosed: failure.errorKind(-32)   # as a write on a closed pipe
  elif code <= TlsErrorBase and code >= TlsAlertBase - 255: ProtocolError
  else: failure.errorKind(code)

proc checkTls*(code: int) {.raises.} =
  if code < 0: raise errorKind(code)
