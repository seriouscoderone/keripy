# -*- encoding: utf-8 -*-
"""
keri.cli.common.dryrun module

ADR-004 §4 confirmation adapter over services.planning: flag exclusivity,
preview rendering (exit 10), non-interactive approval refusal (exit 8) and
constant-time stale-token rejection (exit 5). It is an adapter, not a
second planner, and implements no domain mutation.
"""
import json
from dataclasses import dataclass

from . import errors
from ..services import planning


@dataclass(frozen=True)
class ConfirmFlags:
    dry_run: bool = False
    confirm_token: str | None = None
    yes: bool = False

    def check(self):
        """--dry-run, --confirm-token and --yes: at most one (ADR-004 §4.3)."""
        given = [name for name, on in (("--dry-run", self.dry_run), ("--confirm-token", self.confirm_token is not None),
                                       ("--yes", self.yes)) if on]
        if len(given) > 1:
            raise errors.usage_error("INVALID_ARGUMENT", argument=given[1],
                                     message="--dry-run, --confirm-token and --yes are mutually exclusive")
        return self


def preview_unsupported():
    return errors.usage_error("PREVIEW_UNSUPPORTED")


def stale_confirmation():
    return errors.KliError("STALE_CONFIRMATION", errors.Category.CONFLICT, errors.public_message("STALE_CONFIRMATION"))


def confirmation_required():
    return errors.KliError("CONFIRMATION_REQUIRED", errors.Category.INPUT_REQUIRED,
                           "this operation needs confirmation and no terminal is available",
                           suggested_action="re-run with --dry-run to preview, then pass --confirm-token <token> or --yes")


def render_human(preview_obj):
    return json.dumps(preview_obj, indent=2, ensure_ascii=False) + "\n"


def render_preview(renderer, operation, *, session, aliases=()):
    """Plan through the readonly session and render the preview (exit 10);
    a missing hook is PREVIEW_UNSUPPORTED / 2."""
    try:
        plan_obj = planning.plan(operation, session=session)
    except planning.PreviewUnsupported:
        return renderer.error(preview_unsupported())
    preview_obj = planning.preview(plan_obj, aliases=aliases)
    if renderer.mode.machine:
        return renderer.result(preview_obj, dry_run=True)
    renderer.stdout.write(render_human(preview_obj))
    renderer.stdout.flush()
    return errors.EXIT_DRY_RUN


def require_approval(flags, fresh_plan, *, interactive):
    """ADR-004 §4.4-4.5 before any writable open: --yes approves; a token is
    compared constant-time against the fresh plan (mismatch 5); otherwise a
    non-interactive invocation fails 8. Returns None when approved; an
    interactive caller with no flag gets False and must prompt itself."""
    flags.check()
    if flags.yes:
        return True
    if flags.confirm_token is not None:
        if not planning.token_matches(planning.confirmation_token(fresh_plan), flags.confirm_token):
            raise stale_confirmation()
        return True
    if not interactive:
        raise confirmation_required()
    return False
