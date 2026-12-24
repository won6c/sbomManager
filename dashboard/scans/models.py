from django.db import models


class Scan(models.Model):
    """One scan of one target. `data` is devsecops.results.load()."""
    target = models.CharField("대상", max_length=200)
    scanned_at = models.DateTimeField("검사 시각")
    data = models.JSONField()

    class Meta:
        ordering = ["-scanned_at", "-pk"]
        constraints = [models.UniqueConstraint(fields=["target", "scanned_at"], name="one_scan_per_target_and_time")]

    def previous(self) -> "Scan | None":
        return Scan.objects.filter(target=self.target, scanned_at__lt=self.scanned_at).first()


class Review(models.Model):
    """What a person decided about one finding of a target. It holds for later scans that report the same finding.
    The gate does not read it: exceptions to the gate live in ci/gate-ignores.json."""
    class Status(models.TextChoices):
        TODO = "todo", "확인 필요"
        ACT = "act", "조치 필요"
        OK = "ok", "문제 없음"

    target = models.CharField(max_length=200)
    key = models.CharField(max_length=64)                    # findings.key(): sha256 of what identifies the finding
    status = models.CharField(max_length=4, choices=Status.choices, default=Status.TODO)
    note = models.CharField(max_length=500, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["target", "key"], name="one_review_per_finding")]
