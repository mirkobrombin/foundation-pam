# pam

Linux-PAM for Foundation programs: the calls a PAM module makes on the handle it receives, an
interactive login for programs that authenticate people, and a transaction whose prompts are
answered from a list, for testing modules and service files.

| Name | Does |
| --- | --- |
| `HandleOf` | wrap the `pam_handle_t` a module entry point receives |
| `Handle.User` | the user name, asked through the conversation when the application gave none |
| `Handle.Ask`, `Handle.AskVisible` | prompt through the conversation, the answer as bytes |
| `Handle.Tell`, `Handle.Warn` | show information or an error through the conversation |
| `Handle.Keep`, `Handle.Kept` | keep a secret between the phases of a transaction, zeroed at `pam_end` |
| `Arguments`, `HasArgument` | the module arguments from the service file |
| `StartLogin` | authenticate a user on a thread of its own; what PAM asks arrives through `Next` |
| `Login.Next`, `Answer`, `GiveUp` | read a prompt, answer it, or refuse to |
| `Login.Prompts` | a descriptor to wait on in an event loop while PAM asks |
| `Login.PutEnv`, `SetCredentials`, `OpenSession`, `CloseSession`, `Environment` | the session once the user is in |
| `OpenLogin` | a transaction for a session that starts without authentication |
| `Start` | start a `Transaction` for a service, reading service files from a directory or the system |
| `Success`, `AuthError`, `HiddenPrompt`, ... | the PAM return codes and message styles |

Answers and kept secrets travel through buffers that are zeroed when they are freed. A user name
that is not UTF-8 is refused with `UserUnknown`. Only a module may keep data: libpam refuses
`pam_set_data` from an application. A `Login` authenticates on its own thread, so a slow module
never blocks the program; `End` gives up a prompt still waiting and joins that thread.

A module exports its entry points with `extern c fn ... as pam_sm_authenticate` and is built with
`foundationc build-library --kind shared`.

## Use

```
dependency pam ^0.2.0 registry foundation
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

A program that lets people log in:

```foundation
var login = pam.StartLogin("login", user, "")
var said = login.Next()
while said.Kind != "done" && said.Kind != "failed" {
    if said.Kind == "secret" || said.Kind == "visible" {
        discard login.Answer(readAnswer(said.Text))
    }
    said = login.Next()
}
login.Settle()
if said.Kind == "done" && login.OpenSession(0) == pam.Success() {
    runSession(login.Environment())
    discard login.CloseSession(0)
}
login.End()
```

## Tests

The tests need `libpam` with `pam_permit`, `pam_deny` and `pam_unix`.

```sh
foundationc package resolve .
foundationc test .
```

## License

MIT OR Apache-2.0.
