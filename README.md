# ferm

ferm is a coding-agent skill for deciding whether a feature does what you asked. You and your agent agree on acceptance criteria before implementation. Then two independent investigators using different models test the same frozen version and look for ways it could fail.

You get an HTML review showing what you expected, what actually happened, where the investigators disagree, and what remains unproven. You decide whether to accept the work.

## Try it

Run this from your project directory.

```sh
git clone https://github.com/nickdirienzo/ferm.git .agents/skills/ferm
```

Start a conversation with your coding agent.

> Use ferm for this feature. Before we build it, help me decide what it needs to guarantee.

The bundled helpers run locally on macOS or Linux with Python 3.9 or later.
