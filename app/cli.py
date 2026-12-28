"""Command-line entry point for Volk."""
from __future__ import annotations


import typer
from rich.console import Console
from rich.table import Table

from . import first_start
from .config import settings
from .db import Store
from .seed import ensure_defaults
from .users import UserError, accounts_in_use, add_user, change_user, list_users

cli = typer.Typer(add_completion=False, help="Volk - evidence-first threat hunting & incident response harness (read-only).")
console = Console()


@cli.command()
def serve(host: str = typer.Option(None, help="Bind address (default from VOLK_BIND or 127.0.0.1)."),
          port: int = typer.Option(None, help="Port (default from VOLK_PORT or 8765).")) -> None:
    """Run the local web UI and API."""
    effective_host = host or settings.bind_host
    first_start.listening_on = effective_host
    import uvicorn
    uvicorn.run("app.main:app", host=effective_host, port=port or settings.port, log_level="info")


@cli.command()
def init() -> None:
    """Create the local database with default settings."""
    ensure_defaults(Store())
    console.print(f"Data directory: {settings.data_dir}")
    console.print("Run [bold]volk serve[/bold] and open http://127.0.0.1:8765")


user_cli = typer.Typer(help="Accounts for people who use Volk. A forgotten password is replaced here.")
cli.add_typer(user_cli, name="user")


def _do(change, done: str) -> None:
    try:
        change()
    except UserError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    console.print(done)


@user_cli.command("add")
def user_add(name: str, role: str = typer.Option("analyst", help="analyst, manager or admin. Only admins may change connectors, providers and settings."),
             password: str = typer.Option(..., prompt=True, confirmation_prompt=True, hide_input=True, envvar="VOLK_NEW_PASSWORD")) -> None:
    """Create an account."""
    store = Store()
    first = not accounts_in_use(store)
    _do(lambda: add_user(store, name, password, role), f"Account {name.lower()} created." + (" Everybody now has to sign in with an account; VOLK_PASSWORD alone no longer works." if first else ""))


@user_cli.command("password")
def user_password(name: str, password: str = typer.Option(..., prompt=True, confirmation_prompt=True, hide_input=True, envvar="VOLK_NEW_PASSWORD")) -> None:
    """Set a new password and end all sessions of this account."""
    _do(lambda: change_user(Store(), name, password=password), "Password changed. Existing sessions are signed out.")


@user_cli.command("role")
def user_role(name: str, role: str) -> None:
    """Change the role of an account."""
    _do(lambda: change_user(Store(), name, role=role), f"{name.lower()} is now {role}.")


@user_cli.command("disable")
def user_disable(name: str) -> None:
    """Block an account. Its name stays in the audit log."""
    _do(lambda: change_user(Store(), name, active=False), "Account disabled. Its sessions are signed out.")


@user_cli.command("enable")
def user_enable(name: str) -> None:
    """Allow a disabled account again."""
    _do(lambda: change_user(Store(), name, active=True), "Account enabled.")


@user_cli.command("list")
def user_list() -> None:
    """Show all accounts."""
    table = Table("Name", "Role", "Active", "Created")
    for u in list_users(Store()):
        table.add_row(u["name"], u["role"], "yes" if u["active"] else "no", u["created_at"][:10])
    console.print(table)


@cli.command()
def version() -> None:
    """Show version and execution mode."""
    console.print(f"Volk {settings.version} · execution_mode={settings.execution_mode}")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
