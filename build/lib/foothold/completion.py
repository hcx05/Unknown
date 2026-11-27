"""Shell completion scripts generated from the argparse definition.

Engagement names are completed dynamically via `foothold list --plain`.
"""

from __future__ import annotations

import argparse


def _subcommands(parser: argparse.ArgumentParser) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for act in parser._actions:  # noqa: SLF001 - argparse has no public API for this
        if isinstance(act, argparse._SubParsersAction):  # noqa: SLF001
            for name, sp in act.choices.items():
                flags = []
                for a in sp._actions:  # noqa: SLF001
                    flags += [o for o in a.option_strings if o.startswith("--")]
                out[name] = sorted(set(flags) - {"--help"})
    return out


def bash(parser: argparse.ArgumentParser) -> str:
    subs = _subcommands(parser)
    cases = "\n".join(
        f'        {name}) opts="{" ".join(flags)}" ;;' for name, flags in sorted(subs.items())
    )
    return f'''# foothold bash completion — eval "$(foothold completion bash)"
_foothold() {{
    local cur prev sub opts
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    if [[ "$prev" == "-e" || "$prev" == "--engagement" ]]; then
        COMPREPLY=( $(compgen -W "$(foothold list --plain 2>/dev/null)" -- "$cur") ); return
    fi
    sub=""
    for w in "${{COMP_WORDS[@]:1:COMP_CWORD-1}}"; do
        case "$w" in -*) ;; *) sub="$w"; break ;; esac
    done
    if [[ -z "$sub" ]]; then
        COMPREPLY=( $(compgen -W "{" ".join(sorted(subs))} -e --engagement --version" -- "$cur") ); return
    fi
    opts=""
    case "$sub" in
{cases}
    esac
    if [[ "$sub" == "use" ]]; then
        COMPREPLY=( $(compgen -W "$(foothold list --plain 2>/dev/null)" -- "$cur") ); return
    fi
    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
    else
        COMPREPLY=( $(compgen -f -- "$cur") )
    fi
}}
complete -o filenames -F _foothold foothold
'''


def zsh(parser: argparse.ArgumentParser) -> str:
    subs = _subcommands(parser)
    descs = []
    for act in parser._actions:  # noqa: SLF001
        if isinstance(act, argparse._SubParsersAction):  # noqa: SLF001
            for ca in act._choices_actions:  # noqa: SLF001
                h = (ca.help or "").replace("'", "").replace(":", "\\:")
                descs.append(f"'{ca.dest}:{h}'")
    cases = "\n".join(
        f"        {name}) _arguments '*:file:_files' {' '.join(repr(f) for f in flags)} ;;"
        for name, flags in sorted(subs.items())
    )
    return f'''#compdef foothold
# foothold zsh completion — eval "$(foothold completion zsh)"
_foothold_engagements() {{ local -a e; e=(${{(f)"$(foothold list --plain 2>/dev/null)"}}); _describe engagement e }}
_foothold() {{
    local -a subcmds
    subcmds=({" ".join(descs)})
    if (( CURRENT == 2 )); then
        _describe command subcmds; return
    fi
    if [[ "${{words[CURRENT-1]}}" == (-e|--engagement) ]]; then
        _foothold_engagements; return
    fi
    case "${{words[2]}}" in
        use) _foothold_engagements ;;
{cases}
    esac
}}
compdef _foothold foothold
'''
