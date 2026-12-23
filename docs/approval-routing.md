# Approval routing

A command on one machine asks a person to approve one exact command line. The
person reads it on their own device and signs an approval or a denial there.
The asking command blocks until it has verified the answer.

The device fetches requests by running a command you configure, usually `ssh`.
That connection is not trusted. The signature, audience, expiry and nonce
decide whether an answer counts.

## Set up the asking machine

Export the person's public enrollment on the device and import it on the asking
machine as an approver. The directory name is the approver's name.

```text
signet trust export --output phone.json
signet trust import --policy ~/.signet/approvers/phone --file phone.json \
  --fingerprint <sha256> --mode yubikey-touch --class yubikey-fido2
```

Repeat the import with `--confirm <digest>` after you compare the preview.
Import a public enrollment only. A signer policy under `approvers` refuses,
because the asking machine must not hold the key that answers.

## Set up the device

Make a key that does nothing except poll. It needs no touch and no passphrase
prompt, so give it no other use.

```text
ssh-keygen -t ed25519 -N "" -f ~/.ssh/signet-poll
```

Restrict it on the asking machine to one command. Add this line to
`~/.ssh/authorized_keys` there, with the public half of the poll key.

```text
restrict,command="/usr/local/bin/signet approval exchange" ssh-ed25519 <public key>
```

Then add the source on the device. The audience is the name requests from this
machine must carry. `-i` takes the absolute path of the poll key.

```text
signet inbox source add --name builder --audience builder -- \
  /usr/bin/ssh -F none -T -a -x -i <poll key> -o IdentitiesOnly=yes \
  -o IdentityAgent=none -o BatchMode=yes \
  -o PreferredAuthentications=publickey \
  -o ControlMaster=no -o ControlPath=none \
  <user>@<host> /usr/local/bin/signet approval exchange
```

`-F none` and `IdentityAgent=none` keep your other keys out of the login. Without
them `ssh` can offer a security key, and the login then asks for a touch that
looks like an approval. Log in once by hand first so that `ssh` knows the host
key.

An unprotected poll key can be copied. Whoever holds it can read the waiting
requests and deliver answers, but cannot sign one.

## Ask

```text
signet approval request --command "cargo publish" \
  --working-directory /home/build/project --audience builder
```

| Exit | Meaning |
|---|---|
| 0 | Approved. The signature verified and the nonce was consumed. |
| 10 | Denied. The signature verified and the nonce was consumed. |
| 11 | No answer. The request expired or you interrupted the command. |
| 2, 3, 4 | Refused, invalid input or a local failure. |

Only exit 0 is an approval. Exits 0, 10 and 11 print one JSON result on standard
output. Run exactly the text you submitted; Signet does not run it.

The terminal shows the request id, the approver and the deadline. It does not
show the command, because the person must read that on their own device.

`--approver` names one of several approvers. `--lifetime` is 1 to 3600 seconds
and 300 by default. If the command is killed or fails locally, the request stays
open. Continue it with `signet approval wait --request <id>`. An interrupt
withdraws it. If the clock was set back to before the request was made, correct
it before you continue.

At most 4 requests of one home can wait at the same time.

## Answer

```text
signet inbox review
```

The review shows one request at a time with the name you gave its source. That
name is your own configuration. Signet has not authenticated the machine, or
which user or agent on it asked.

| Word | Effect |
|---|---|
| `approve` | Signs the request with your enrolled keys. |
| `deny` | Signs a denial with the same keys and the same touch or PIN. |
| `dismiss` | Hides the request. Nothing is signed or sent, and the asking command waits until it expires. |
| `continue` | Offered after an interrupted signing. Tries the same answer again. |

Once signing has begun, the choice between approving and denying is final.
`--once` stops after one request. `signet inbox list` shows sources and entries
without their text.

Signet limits each source to 4 undecided requests and 12 new requests an hour.
Approved requests do not count against the hourly limit. The review reports
what it holds back and why. `signet inbox source reset --name <name>` starts the
hourly count again. If it reports that requests expired on arrival or are not
yet open, compare the clocks of both machines.

## Limits

This protects against the connection and other machines. It does not stop a
program that runs as the same user on the asking machine: it can replace
`signet`, edit `approvers`, or run the command without asking. Verify where
that program cannot write if you need more.

WSL on your own Windows machine is not a separate machine. By default a program in
WSL can start Windows programs as you and write under `/mnt/c`, so it can change
the inbox, its limits or `signet` itself. Your key gesture still protects the
signature. Turn off `interop` and `automount` in the WSL configuration to close
that path.

A signature you made stays valid until the request expires, even when the asking
command stopped waiting.
