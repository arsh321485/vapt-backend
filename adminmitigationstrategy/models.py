from django.db import models


class VulnerabilityLookupView(models.Model):
    """
    Placeholder model for the Super Admin "Vulnerability Lookup" tab.
    Data is fetched from / generated into MongoDB — no DB table created.
    """
    vulnerability_name = models.CharField(max_length=255, primary_key=True)

    class Meta:
        managed = False
        verbose_name = "Vulnerability Lookup"
        verbose_name_plural = "Vulnerability Lookup"

    def __str__(self):
        return self.vulnerability_name
