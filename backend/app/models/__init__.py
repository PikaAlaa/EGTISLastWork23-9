"""
Import all models here so Base.metadata.create_all() (or Alembic) can
discover every table by importing this package once.
"""

from app.models.blacklist import BlacklistEntry
from app.models.brand import BrandDomain, EgyptianBrand
from app.models.community_report import CommunityReport
from app.models.feed_update import FeedUpdate
from app.models.scan import ScanRequest, ScanResult

__all__ = [
    "BlacklistEntry",
    "EgyptianBrand",
    "BrandDomain",
    "ScanRequest",
    "ScanResult",
    "CommunityReport",
    "FeedUpdate",
]

from app.models.snapshot import FeedSnapshot
from app.models.feed_observation import FeedObservation
from app.models.indicator import Indicator, IndicatorSighting, CorrelationStoplist
from app.models.finding import (Campaign, Incident, FindingRecord, FindingIndicator, FindingAttack,
                                IncidentIndicator, IncidentLink, IncidentEvent, FindingDevice)
from app.models.attack import AttackTechnique

from app.models.malware import MalwareScan
from app.models.network_windows import NetworkWindowsImport
from app.models.host_import import HostImport

from app.models.agent_device import AgentBatch, Device, DevicePairingToken
