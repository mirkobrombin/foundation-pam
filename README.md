# pam

Linux-PAM for Foundation programs: the calls a PAM module makes on the handle it receives, and an
application-side transaction whose prompts are answered from a list, for testing modules and
service files.

| Name | Does |
| --- | --- |
| `HandleOf` | wrap the `pam_handle_t` a module entry point receives |
| `Handle.User` | the user name, asked through the conversation when the application gave none |
| `Handle.Ask`, `Handle.AskVisible` | prompt through the conversation, the answer as bytes |
| `Handle.Tell`, `Handle.Warn` | show information or an error through the conversation |
| `Handle.Keep`, `Handle.Kept` | keep a secret between the phases of a transaction, zeroed at `pam_end` |
| `Arguments`, `HasArgument` | the module arguments from the service file |
| `Start` | start a `Transaction` for a service, reading service files from a directory or the system |
| `Success`, `AuthError`, `HiddenPrompt`, ... | the PAM return codes and message styles |

Answers and kept secrets travel through buffers that are zeroed when they are freed. A user name
that is not UTF-8 is refused with `UserUnknown`. Only a module may keep data: libpam refuses
`pam_set_data` from an application.

A module exports its entry points with `extern c fn ... as pam_sm_authenticate` and is built with
`foundationc build-library --kind shared`.

## Use

```
dependency pam ^0.1.0 registry foundation
```

```foundation
import pam
import std.bytes

extern c fn Authenticate(
    handle *void,
    flags i32,
    count i32,
    values *const *const u8
) i32 as pam_sm_authenticate {
    const secret = pam.HandleOf(handle).Ask("PIN: ") else code {
        return code
    }
    if bytes.ConstantTimeEqual(secret, bytes.FromText("1234")) {
        return pam.Success()
    }
    pam.AuthError()
}
```

## Tests

The tests need `libpam` and its headers; they run transactions against `pam_permit` and `pam_deny`.

```sh
foundationc package resolve .
foundationc test .
```

## License

MIT OR Apache-2.0.
