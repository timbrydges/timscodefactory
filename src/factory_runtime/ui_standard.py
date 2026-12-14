"""Bonus Library UI design standard, applied to every drafted task that changes a page.

The Builder receives these rules as contract requirements, the independent reviewer
reviews against the same contract (and must reject a candidate that misses them),
and the generated acceptance test checks the machine-verifiable part: each changed
page or component uses the shared classes and has no inline styles. Changing the
rules changes VERSION and every later contract digest.
"""
import re

VERSION = 'bonus-library-ui-v1'
UI_PATH = re.compile(r'src/(app|components)/.+\.tsx')
NOT_UI = re.compile(r'(^|/)route\.tsx?$')

RULES = (
    'Use the existing design system in src/app/globals.css: colours only through its tokens '
    '(var(--ink), --muted, --paper, --card, --line, --accent, --accent-dark, --danger); no other hard-coded colours.',
    'Forms use className="form": every input, select and textarea has a visible label above it, full width; '
    'helper text in <small>; status text in className="form-message"; errors in className="error". '
    'Never use placeholder text instead of a label.',
    'One primary button per form (the default button style); other actions use className="secondary".',
    'Group each feature in its own section with an <h2> heading and one short muted sentence saying what it is for; '
    'lists use className="draft-list" rows; empty states use className="empty" with a helpful sentence.',
    'No inline style attributes. New styles go in a .css file in allowed_paths, imported by the component, '
    'using the tokens above; spacing and radii match globals.css (.7rem radius, .7rem-1rem gaps).',
    'Responsive: one column under 720px wide and no horizontal scrolling at 360px.',
    'Read-only values the owner copies (URLs, tokens) are shown in a monospace read-only field with a Copy button.',
    'Professional copy: sentence-case labels, plain words, no developer jargon or raw identifiers shown to users.',
)


def ui_paths(paths):
    """The changed paths that render UI (pages and components, not API routes)."""
    return [p for p in paths if UI_PATH.fullmatch(p) and not NOT_UI.search(p)]


def requirements(paths):
    if not ui_paths(paths):
        return []
    return [f'UI design standard {VERSION} (the reviewer rejects UI that misses any rule): {rule}' for rule in RULES]


def criteria(paths):
    return [criterion for path in ui_paths(paths) for criterion in (
        {'type': 'source_contains', 'path': path, 'text': 'className='},
        {'type': 'source_excludes', 'path': path, 'text': 'style={{'})]
