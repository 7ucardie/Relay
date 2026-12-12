# Relay: flows

How the common questions go, step by step, with the names of the menus and dialogs as they are in the app. The diagrams are [Mermaid](https://mermaid.js.org), which GitHub draws.

## Who is my Mac talking to?

```mermaid
flowchart TD
    A["Open Relay › Connections"] --> B{"Names wanted?"}
    B -- "yes" --> C["View › Resolve Names:<br/>asks your DNS server"]
    B -- "no" --> D["Addresses stay on this Mac"]
    C --> E["View › By Remote Host"]
    D --> E
    E --> F["Select a host"]
    F --> G{"Unknown?"}
    G -- "yes" --> H["Who Owns This Address?<br/>(whois, only now)"]
    G -- "which process" --> I["Inspect in Redline"]
```

## What is listening?

```mermaid
flowchart TD
    A["View › Listening Ports"] --> B["Port and what it is usually for:<br/>:3000, :5432 postgresql…"]
    B --> C["Select a port"]
    C --> D["Inspect in Redline"]
    D --> E{"Should it run?"}
    E -- "no" --> F["Redline › Quit Process…"]
```

## From a script

```mermaid
flowchart LR
    A["relay-cli"] --> T["Table or JSON"]
    B["relay-cli --names"] --> T
    C["relay-cli --no-addresses --json"] --> T
```

## In Patina

```mermaid
flowchart LR
    L["Relay: a connection or port"] -- "Inspect in Redline" --> R["Redline on the process<br/>that owns it"]
```
