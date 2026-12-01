/* PAM for Foundation programs: the module side (the user, the
 * conversation, data kept between the phases, the arguments) and the
 * application side (a transaction that answers prompts from a list).
 *
 * Secrets cross this boundary as buffers allocated here; whoever is done
 * with one hands it back to foundation_pam_release, which zeroes it. */

#define _GNU_SOURCE

#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "foundation/library.h"

enum { PAM_FDN_ANSWERS = 32 };

static const int foundation_pam_codes[] = {
    PAM_SUCCESS,          PAM_AUTH_ERR,       PAM_CONV_ERR,
    PAM_USER_UNKNOWN,     PAM_AUTHINFO_UNAVAIL, PAM_BUF_ERR,
    PAM_SESSION_ERR,      PAM_ACCT_EXPIRED,   PAM_SERVICE_ERR,
    PAM_SYSTEM_ERR,       PAM_PERM_DENIED,    PAM_CRED_ERR,
    PAM_IGNORE,           PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON,
    PAM_ERROR_MSG,        PAM_TEXT_INFO,      PAM_MAXTRIES,
    PAM_NEW_AUTHTOK_REQD, PAM_ABORT};

/* Returns the value of the PAM constant at index, or -1 past the table. */
int32_t foundation_pam_code(int32_t index) {
    const int32_t count =
        (int32_t)(sizeof(foundation_pam_codes) / sizeof(foundation_pam_codes[0]));
    if (index < 0 || index >= count) {
        return -1;
    }
    return foundation_pam_codes[index];
}

static char *foundation_pam_text(const fdn_string *value) {
    char *copy = malloc(value->length + 1);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, value->data, value->length);
    copy[value->length] = '\0';
    return copy;
}

static size_t foundation_pam_sequence(const unsigned char *at, size_t left) {
    size_t need;
    size_t index;
    if (at[0] < 0x80) {
        return 1;
    }
    if (at[0] >= 0xc2 && at[0] <= 0xdf) {
        need = 2;
    } else if (at[0] >= 0xe0 && at[0] <= 0xef) {
        need = 3;
    } else if (at[0] >= 0xf0 && at[0] <= 0xf4) {
        need = 4;
    } else {
        return 0;
    }
    if (left < need) {
        return 0;
    }
    for (index = 1; index < need; ++index) {
        if ((at[index] & 0xc0) != 0x80) {
            return 0;
        }
    }
    if (need == 3 && ((at[0] == 0xe0 && at[1] < 0xa0) || (at[0] == 0xed && at[1] >= 0xa0))) {
        return 0;
    }
    if (need == 4 && ((at[0] == 0xf0 && at[1] < 0x90) || (at[0] == 0xf4 && at[1] >= 0x90))) {
        return 0;
    }
    return need;
}

/* Copies a C string into Foundation text, bytes that are not UTF-8
 * becoming U+FFFD. */
static fdn_string foundation_pam_string(const char *value) {
    const unsigned char *at = (const unsigned char *)(value == NULL ? "" : value);
    size_t left = strlen((const char *)at);
    char *copy = fdn_alloc(left * 3 + 1);
    size_t length = 0;
    fdn_string result;
    while (left > 0) {
        size_t step = foundation_pam_sequence(at, left);
        if (step == 0) {
            memcpy(copy + length, "\xef\xbf\xbd", 3);
            length += 3;
            step = 1;
        } else {
            memcpy(copy + length, at, step);
            length += step;
        }
        at += step;
        left -= step;
    }
    copy[length] = '\0';
    result.data = copy;
    result.length = length;
    result.owned = 1;
    return result;
}

/* Returns a zeroed buffer of length bytes, or NULL. */
uint8_t *foundation_pam_buffer(uint64_t length) {
    return calloc(1, length == 0 ? 1 : (size_t)length);
}

/* Zeroes and frees a buffer this file handed out. */
void foundation_pam_release(uint8_t *buffer, uint64_t length) {
    if (buffer == NULL) {
        return;
    }
    explicit_bzero(buffer, (size_t)length);
    free(buffer);
}

static int foundation_pam_valid(const char *value) {
    const unsigned char *at = (const unsigned char *)value;
    size_t left = strlen(value);
    while (left > 0) {
        const size_t step = foundation_pam_sequence(at, left);
        if (step == 0) {
            return 0;
        }
        at += step;
        left -= step;
    }
    return 1;
}

/* Returns the name of the user the transaction is for, asking for it
 * through the conversation when nobody gave one. A name that is not UTF-8
 * names no user a Foundation program can look up. */
fdn_string foundation_pam_user(void *handle, int32_t *code) {
    const char *user = NULL;
    *code = pam_get_user((pam_handle_t *)handle, &user, NULL);
    if (*code == PAM_SUCCESS && (user == NULL || !foundation_pam_valid(user))) {
        *code = PAM_USER_UNKNOWN;
    }
    if (*code != PAM_SUCCESS) {
        return fdn_string_static("", 0);
    }
    return foundation_pam_string(user);
}

static int foundation_pam_converse(pam_handle_t *handle, int style, const fdn_string *text,
                                   char **answer) {
    const void *item = NULL;
    const struct pam_conv *conversation;
    struct pam_message message;
    const struct pam_message *messages[1];
    struct pam_response *responses = NULL;
    char *shown;
    int code;
    *answer = NULL;
    code = pam_get_item(handle, PAM_CONV, &item);
    if (code != PAM_SUCCESS || item == NULL) {
        return PAM_CONV_ERR;
    }
    conversation = item;
    if (conversation->conv == NULL) {
        return PAM_CONV_ERR;
    }
    shown = foundation_pam_text(text);
    if (shown == NULL) {
        return PAM_BUF_ERR;
    }
    message.msg_style = style;
    message.msg = shown;
    messages[0] = &message;
    code = conversation->conv(1, messages, &responses, conversation->appdata_ptr);
    free(shown);
    if (code != PAM_SUCCESS || responses == NULL) {
        return PAM_CONV_ERR;
    }
    *answer = responses[0].resp;
    free(responses);
    return PAM_SUCCESS;
}

/* Asks through the conversation and returns the answer in a buffer for
 * foundation_pam_release; the copy the conversation made is zeroed. */
uint8_t *foundation_pam_ask(void *handle, int32_t style, const fdn_string *prompt,
                            uint64_t *length, int32_t *code) {
    char *answer = NULL;
    uint8_t *buffer;
    size_t size;
    *length = 0;
    *code = foundation_pam_converse((pam_handle_t *)handle, style, prompt, &answer);
    if (*code != PAM_SUCCESS) {
        return NULL;
    }
    if (answer == NULL) {
        *code = PAM_CONV_ERR;
        return NULL;
    }
    size = strlen(answer);
    buffer = foundation_pam_buffer(size);
    if (buffer == NULL) {
        explicit_bzero(answer, size);
        free(answer);
        *code = PAM_BUF_ERR;
        return NULL;
    }
    memcpy(buffer, answer, size);
    explicit_bzero(answer, size);
    free(answer);
    *length = size;
    return buffer;
}

/* Shows a message through the conversation. */
int32_t foundation_pam_tell(void *handle, int32_t style, const fdn_string *text) {
    char *answer = NULL;
    const int code = foundation_pam_converse((pam_handle_t *)handle, style, text, &answer);
    if (answer != NULL) {
        explicit_bzero(answer, strlen(answer));
        free(answer);
    }
    return code;
}

typedef struct {
    uint64_t length;
    uint8_t *data;
} foundation_pam_kept;

static void foundation_pam_forget(pam_handle_t *handle, void *data, int status) {
    foundation_pam_kept *kept = data;
    (void)handle;
    (void)status;
    if (kept == NULL) {
        return;
    }
    foundation_pam_release(kept->data, kept->length);
    explicit_bzero(kept, sizeof(*kept));
    free(kept);
}

/* Keeps a buffer from foundation_pam_buffer under a name until the
 * transaction ends, when it is zeroed. The buffer belongs to the
 * transaction from here on, also when keeping it fails. */
int32_t foundation_pam_keep(void *handle, const fdn_string *name, uint8_t *data,
                            uint64_t length) {
    foundation_pam_kept *kept = malloc(sizeof(*kept));
    char *key = foundation_pam_text(name);
    int code;
    if (kept == NULL || key == NULL) {
        free(kept);
        free(key);
        foundation_pam_release(data, length);
        return PAM_BUF_ERR;
    }
    kept->length = length;
    kept->data = data;
    code = pam_set_data((pam_handle_t *)handle, key, kept, foundation_pam_forget);
    free(key);
    if (code != PAM_SUCCESS) {
        foundation_pam_forget((pam_handle_t *)handle, kept, 0);
    }
    return code;
}

/* Returns what was kept under a name; the transaction still owns it. */
const uint8_t *foundation_pam_kept_data(void *handle, const fdn_string *name, uint64_t *length,
                                        int32_t *code) {
    const void *data = NULL;
    const foundation_pam_kept *kept;
    char *key = foundation_pam_text(name);
    *length = 0;
    if (key == NULL) {
        *code = PAM_BUF_ERR;
        return NULL;
    }
    *code = pam_get_data((const pam_handle_t *)handle, key, &data);
    free(key);
    if (*code == PAM_SUCCESS && data == NULL) {
        *code = PAM_NO_MODULE_DATA;
    }
    if (*code != PAM_SUCCESS) {
        return NULL;
    }
    kept = data;
    *length = kept->length;
    return kept->data;
}

/* Returns the module argument at index. */
fdn_string foundation_pam_argument(int32_t count, const char *const *values, int32_t index) {
    if (values == NULL || index < 0 || index >= count || values[index] == NULL) {
        return fdn_string_static("", 0);
    }
    return foundation_pam_string(values[index]);
}

typedef struct {
    char *answers[PAM_FDN_ANSWERS];
    int count;
    int next;
    char *shown;
    size_t shown_length;
} foundation_pam_script;

static void foundation_pam_note(foundation_pam_script *script, int style, const char *text) {
    const size_t length = strlen(text);
    char *grown = realloc(script->shown, script->shown_length + length + 3);
    if (grown == NULL) {
        return;
    }
    script->shown = grown;
    script->shown[script->shown_length++] = (char)('0' + style);
    memcpy(script->shown + script->shown_length, text, length);
    script->shown_length += length;
    script->shown[script->shown_length++] = '\n';
    script->shown[script->shown_length] = '\0';
}

static int foundation_pam_answer(int count, const struct pam_message **messages,
                                 struct pam_response **responses, void *data) {
    foundation_pam_script *script = data;
    struct pam_response *out;
    int index;
    if (count <= 0 || count > PAM_MAX_NUM_MSG) {
        return PAM_CONV_ERR;
    }
    out = calloc((size_t)count, sizeof(*out));
    if (out == NULL) {
        return PAM_BUF_ERR;
    }
    for (index = 0; index < count; ++index) {
        const struct pam_message *message = messages[index];
        foundation_pam_note(script, message->msg_style, message->msg == NULL ? "" : message->msg);
        if (message->msg_style != PAM_PROMPT_ECHO_OFF && message->msg_style != PAM_PROMPT_ECHO_ON) {
            continue;
        }
        if (script->next >= script->count) {
            free(out);
            return PAM_CONV_ERR;
        }
        out[index].resp = strdup(script->answers[script->next++]);
    }
    *responses = out;
    return PAM_SUCCESS;
}

typedef struct {
    pam_handle_t *handle;
    struct pam_conv conversation;
    foundation_pam_script script;
    int last;
} foundation_pam_transaction;

/* Starts a transaction whose prompts are answered, in order, by the
 * entries of answers between NUL bytes. An empty directory reads the
 * services from the system configuration. */
void *foundation_pam_start(const fdn_string *service, const fdn_string *user,
                           const fdn_string *answers, const fdn_string *directory,
                           int32_t *code) {
    foundation_pam_transaction *transaction = calloc(1, sizeof(*transaction));
    char *name = foundation_pam_text(service);
    char *login = foundation_pam_text(user);
    char *where = foundation_pam_text(directory);
    size_t offset = 0;
    *code = PAM_BUF_ERR;
    if (transaction == NULL || name == NULL || login == NULL || where == NULL) {
        goto done;
    }
    while (offset < answers->length && transaction->script.count < PAM_FDN_ANSWERS) {
        const char *at = answers->data + offset;
        const size_t length = strnlen(at, answers->length - offset);
        char *answer = malloc(length + 1);
        if (answer == NULL) {
            goto done;
        }
        memcpy(answer, at, length);
        answer[length] = '\0';
        transaction->script.answers[transaction->script.count++] = answer;
        offset += length + 1;
    }
    transaction->conversation.conv = foundation_pam_answer;
    transaction->conversation.appdata_ptr = &transaction->script;
    *code = pam_start_confdir(name, login[0] == '\0' ? NULL : login, &transaction->conversation,
                              where[0] == '\0' ? NULL : where, &transaction->handle);
done:
    free(name);
    free(login);
    free(where);
    if (*code != PAM_SUCCESS && transaction != NULL) {
        int index;
        for (index = 0; index < transaction->script.count; ++index) {
            explicit_bzero(transaction->script.answers[index], strlen(transaction->script.answers[index]));
            free(transaction->script.answers[index]);
        }
        free(transaction);
        return NULL;
    }
    return transaction;
}

/* Returns the PAM handle of a transaction. */
void *foundation_pam_handle(void *transaction) {
    return ((foundation_pam_transaction *)transaction)->handle;
}

/* Runs one step of a transaction: 0 authenticate, 1 account, 2 open
 * session, 3 close session, 4 set credentials. */
int32_t foundation_pam_step(void *transaction, int32_t step, int32_t flags) {
    foundation_pam_transaction *running = transaction;
    pam_handle_t *handle = running->handle;
    int code = PAM_SYSTEM_ERR;
    switch (step) {
    case 0:
        code = pam_authenticate(handle, flags);
        break;
    case 1:
        code = pam_acct_mgmt(handle, flags);
        break;
    case 2:
        code = pam_open_session(handle, flags);
        break;
    case 3:
        code = pam_close_session(handle, flags);
        break;
    case 4:
        code = pam_setcred(handle, flags);
        break;
    default:
        break;
    }
    running->last = code;
    return code;
}

/* Returns the messages the transaction showed, each after its style
 * digit and before a newline. */
fdn_string foundation_pam_shown(void *transaction) {
    const foundation_pam_transaction *running = transaction;
    return foundation_pam_string(running->script.shown);
}

/* Ends a transaction and frees it, zeroing the answers it was given. */
int32_t foundation_pam_end(void *transaction) {
    foundation_pam_transaction *running = transaction;
    const int code = pam_end(running->handle, running->last);
    int index;
    for (index = 0; index < running->script.count; ++index) {
        explicit_bzero(running->script.answers[index], strlen(running->script.answers[index]));
        free(running->script.answers[index]);
    }
    free(running->script.shown);
    free(running);
    return code;
}
