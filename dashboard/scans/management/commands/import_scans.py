from datetime import datetime
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from devsecops.results import find, load
from scans.models import Scan


class Command(BaseCommand):
    help = "Load pipeline output folders, openworld_presence files, or a folder that holds several of them"

    def add_arguments(self, parser):
        parser.add_argument("paths", nargs="+", type=Path)
        parser.add_argument("--target", help="name of the target (default: the folder or file name); one scan only")

    def handle(self, paths, target, **options):
        for p in paths:
            if not p.exists():
                raise CommandError(f"{p}: no such file or folder")
        scans = list(dict.fromkeys(q.resolve() for p in paths for q in find(p)))
        if not scans:
            raise CommandError("no scan results found")
        if target and len(scans) > 1:
            raise CommandError("--target needs exactly one scan")
        for q in scans:
            data = load(q)
            scan, created = Scan.objects.update_or_create(
                target=(target or data["name"])[:200], scanned_at=datetime.fromisoformat(data["time"]), defaults={"data": data})
            self.stdout.write(f"{'added' if created else 'updated'} {scan.target} ({data['time']})"
                              + (f"; could not read {', '.join(data['unreadable'])}" if data["unreadable"] else ""))
