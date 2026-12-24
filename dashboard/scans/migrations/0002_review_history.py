import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    """Reviews become a history: rows are added, never changed."""

    dependencies = [migrations.swappable_dependency(settings.AUTH_USER_MODEL), ("scans", "0001_initial")]

    operations = [
        migrations.AlterModelOptions(name="review", options={"ordering": ["-pk"]}),
        migrations.RemoveConstraint(model_name="review", name="one_review_per_finding"),
        migrations.RenameField(model_name="review", old_name="updated_at", new_name="at"),
        migrations.AlterField(model_name="review", name="at", field=models.DateTimeField(auto_now_add=True)),
        migrations.AlterField(model_name="review", name="status", field=models.CharField(
            choices=[("todo", "확인 필요"), ("act", "조치 필요"), ("ok", "문제 없음"), ("fp", "오탐")], default="todo", max_length=4)),
        migrations.AddField(model_name="review", name="until", field=models.DateField(blank=True, null=True)),
        migrations.AddField(model_name="review", name="user", field=models.ForeignKey(
            null=True, on_delete=django.db.models.deletion.SET_NULL, to=settings.AUTH_USER_MODEL)),
        migrations.AddIndex(model_name="review", index=models.Index(fields=["target", "key"], name="review_finding")),
    ]
