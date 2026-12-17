# Writing for Pathwarden

These rules cover every word a user reads: the app, CLI output, error
messages, reports and the docs. Review copy against them like code.

## Write whole, natural sentences

Every note, hint, status line and message is a complete sentence with a
subject and a verb, ending with a period. Say who did what.

| Not this | This |
|---|---|
| Ticked as in the last run. | The domains you chose last time are ticked again. |
| Read from contoso.local just now. | Pathwarden found these trusts on contoso.local just now. |
| Signed in through dc01. | Pathwarden signed in through dc01.emea.contoso.local. |
| Trusts couldn't be read. | Pathwarden couldn't read this domain's trusts, so it will collect only contoso.local. |
| Reloading drops your unsaved changes here. | Reload to see the new version. Your unsaved changes here will be lost. |

Clipped participle phrases ("Ticked as…", "Read from…", "Signed in to…")
read as staccato. If a line could be a telegram, rewrite it.

## Keep it short

- One short line of the key facts. Cut sentences that only reassure.
- Details (versions, paths, timestamps, definitions) go behind an ⓘ.
- An explanation that only matters for one action sits next to that action.
- Short means fewer sentences, never fragments.

## The few exceptions

- Labels, headings, buttons and column names are short noun or verb phrases:
  "Trusted domains", "Retest now", "Untick all".
- Status chips joined with " · " may be fragments:
  "Child domain · same forest · two-way".
- Counts may be fragments: "2 of 3 ticked".

## Plain words

- Name the thing the user knows: the domain, the domain controller, the
  account. Avoid internal names (slice, refresh, plan) on pages.
- No command lines or CLI flags in the app. Those go in the docs.
- An error says what happened and what to do next, in that order.
- No organisation names in examples. Use lab names (GOAD, contoso.local).

## Checking copy

Before a mock-up or a merge, read every new string aloud. Rewrite any
string that isn't a sentence and isn't one of the exceptions above.
