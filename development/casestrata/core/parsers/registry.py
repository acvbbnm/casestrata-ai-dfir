"""Which parser reads a stream (docs/spec/05_DESIGN_SPEC.md 5.6, 6.1).

Every parser is asked how sure it is (``sniff``) and the surest one reads the stream. The generic
text parser answers with the lowest score there is, so it only gets what no parser of a known format
claims. When nobody claims the stream it is ``unsupported``: the ledger keeps its hash and lineage.

Choosing runs in the engine, before a worker is started. The choice is written to the ledger first,
so the kind of a stream is known even when parsing it kills the worker.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from casestrata.core.parsers import Parser, path_of
from casestrata.core.parsers.cloud import CloudTrailParser
from casestrata.core.parsers.cloud_more import (AzureActivityParser, EntraParser, M365UalCsvParser,
                                                M365UalParser)
from casestrata.core.parsers.memory_tools import MemProcFsParser, VolatilityParser
from casestrata.core.parsers.velociraptor import VelociraptorParser
from casestrata.core.parsers.ese_artifacts import EseParser
from casestrata.core.parsers.windows_logs import (AnyDeskParser, DhcpServerLogParser, DnsServerLogParser,
                                                  DotnetUsageParser, ExchangeTrackingParser, FirewallLogParser,
                                                  HostsFileParser, MssqlErrorlogParser, TeamViewerParser)
from casestrata.core.parsers.windows_binary import BootParser, DefenderHistoryParser, EvtParser, JobParser
from casestrata.core.parsers.browsers_more import (ChromiumCookiesParser, ChromiumLoginsParser, ChromiumWebDataParser,
                                                   FirefoxCookiesParser, FirefoxFormsParser, FirefoxLoginsParser,
                                                   NotificationsParser, SafariHistoryParser)
from casestrata.core.parsers.csvfile import CsvParser
from casestrata.core.parsers.export import parsers as export_parsers
from casestrata.core.parsers.linux import AuditParser, EtcTimezoneParser, JournalParser, SyslogParser
from casestrata.core.parsers.journal_file import JournalFileParser
from casestrata.core.parsers.linux_more import (BodyfileParser, DockerJsonParser, EditorHistoryParser, FaillogParser,
                                                LastlogParser, LaunchdPlistParser, LinuxConfigParser, PackageLogParser,
                                                ShellHistoryParser, TzifParser, UacLiveParser, UtmpParser,
                                                WebAccessParser)
from casestrata.core.parsers.linux_logs import CriLogParser, DbServerLogParser, K8sAuditParser, WebErrorParser
from casestrata.core.parsers.collector_logs import HashListParser, KapeLogParser, UacLogParser, VelociraptorMetaParser
from casestrata.core.parsers.cloud_f15 import (ElbAccessParser, GcpAuditParser, GuardDutyParser, NsgFlowParser,
                                             OktaParser, S3AccessParser, VpcFlowParser, WorkspaceParser)
from casestrata.core.parsers.perimeter_logs import (CheckPointParser, CiscoAsaParser, FortiGateParser, NfdumpCsvParser,
                                                  PanOsParser, SquidParser)
from casestrata.core.parsers.mail import EmlParser, MboxParser
from casestrata.core.parsers.macos import (FseventsParser, InstallHistoryParser, InstallLogParser, KnowledgeCParser,
                                           MacPlistParser, QuarantineParser, TccParser, UnifiedLogJsonParser)
from casestrata.core.parsers.mft import MftParser
from casestrata.core.parsers.network_logs import SuricataParser, ZeekParser
from casestrata.core.parsers.pcap import PcapParser
from casestrata.core.parsers.pe import PeParser
from casestrata.core.parsers.prefetch import PrefetchParser
from casestrata.core.parsers.text import TextParser
from casestrata.core.parsers.tool_output import (ArchiveManifestParser, CapaJsonParser, EzToolsCsvParser,
                                                 HayabusaCsvParser, HayabusaJsonParser, PlasoCsvParser,
                                                 PlasoJsonParser, ReadpstMboxParser, TsharkCsvParser,
                                                 TsharkObjectsParser, YaraOutputParser)
from casestrata.core.parsers.usn import UsnParser
from casestrata.core.parsers.windows_evtx import EvtxParser
from casestrata.core.parsers.windows_lnk import LnkParser
from casestrata.core.parsers.windows_registry import RegistryParser
from casestrata.core.parsers.jumplist import JumpListParser
from casestrata.core.parsers.browsers import ActivitiesCacheParser, ChromiumHistoryParser, FirefoxPlacesParser
from casestrata.core.parsers.windows_more import (MpLogParser, PcaParser, PowerShellHistoryParser, RecentFileCacheParser, RecycleBinParser, SetupApiParser, TaskXmlParser, W3cParser, WerParser, WmiRepositoryParser)

# In the order they are asked. Of two parsers that are equally sure the earlier one is taken, so
# the generic parser stays last.
PARSERS: tuple[Parser, ...] = (EvtxParser(), MftParser(), UsnParser(), RegistryParser(), PrefetchParser(),
                               LnkParser(), JumpListParser(), RecentFileCacheParser(), TaskXmlParser(),
                               WmiRepositoryParser(), RecycleBinParser(), PowerShellHistoryParser(), SetupApiParser(),
                               WerParser(), FirewallLogParser(), ExchangeTrackingParser(), W3cParser(), MpLogParser(), PcaParser(),
                               DhcpServerLogParser(), DnsServerLogParser(), MssqlErrorlogParser(), DotnetUsageParser(),
                               AnyDeskParser(), TeamViewerParser(), HostsFileParser(), JobParser(), EvtParser(),
                               BootParser(), DefenderHistoryParser(),
                               JournalFileParser(), UtmpParser(), LastlogParser(), BodyfileParser(),
                               UacLiveParser(), ShellHistoryParser(), LinuxConfigParser(), PackageLogParser(),
                               DockerJsonParser(), WebAccessParser(), TzifParser(), LaunchdPlistParser(),
                               FaillogParser(), EditorHistoryParser(), DbServerLogParser(), WebErrorParser(),
                               CriLogParser(), K8sAuditParser(), KnowledgeCParser(), QuarantineParser(), TccParser(),
                               InstallHistoryParser(), MacPlistParser(), InstallLogParser(), FseventsParser(),
                               UnifiedLogJsonParser(), KapeLogParser(), VelociraptorMetaParser(), UacLogParser(), HashListParser(),
                               GcpAuditParser(), WorkspaceParser(), OktaParser(), GuardDutyParser(), NsgFlowParser(),
                               VpcFlowParser(), S3AccessParser(), ElbAccessParser(), FortiGateParser(), PanOsParser(),
                               CiscoAsaParser(), CheckPointParser(), SquidParser(), NfdumpCsvParser(), MboxParser(),
                               EmlParser(),
                               ChromiumHistoryParser(), FirefoxPlacesParser(), ActivitiesCacheParser(), ChromiumCookiesParser(), ChromiumLoginsParser(),
                               ChromiumWebDataParser(), FirefoxCookiesParser(), FirefoxFormsParser(), FirefoxLoginsParser(),
                               SafariHistoryParser(), NotificationsParser(), PcapParser(), PeParser(), CloudTrailParser(), M365UalParser(), M365UalCsvParser(), EntraParser(),
                               AzureActivityParser(), MemProcFsParser(), VolatilityParser(), VelociraptorParser(), EseParser(), JournalParser(), SuricataParser(), ZeekParser(),
                               AuditParser(), SyslogParser(), EtcTimezoneParser(), HayabusaCsvParser(),
                               HayabusaJsonParser(), PlasoCsvParser(), PlasoJsonParser(), EzToolsCsvParser(),
                               TsharkCsvParser(), YaraOutputParser(), TsharkObjectsParser(), ArchiveManifestParser(),
                               CapaJsonParser(), ReadpstMboxParser(),
                               *export_parsers(), CsvParser(), TextParser())


@dataclass(frozen=True)
class Choice:
    parser: Parser | None          # None: nothing reads this stream
    score: float = 0.0
    broken: tuple[str, ...] = ()   # parsers whose sniff raised or answered something that is no score

    @property
    def artifact(self) -> str | None:
        """What the stream is taken to be (``streams.artifact_guess``), when the parser reads one kind."""
        if self.parser is None or len(self.parser.artifacts) != 1:
            return None
        return self.parser.artifacts[0]


def get(name: str, parsers: Sequence[Parser] = PARSERS) -> Parser | None:
    """The parser called ``name``."""
    for parser in parsers:
        if parser.name == name:
            return parser
    return None


def choose(head: bytes, name: str, parsers: Sequence[Parser] = PARSERS, lineage: str | None = None) -> Choice:
    """The parser for a stream that starts with ``head`` and is called ``name``.

    A parser that knows a file by its folder (a scheduled task's XML has no extension; a cron file
    any name) has ``sniff_path(head, path)`` as well, and is asked that when the lineage is known.
    A parser that leaves the files of some folders alone has ``not_for(path)`` (the generic text
    parser, of a component store). A sniff that fails must not stop the engine on a file an attacker
    wrote: that parser is passed over and named in ``broken`` for the engine to report.
    """
    best: Parser | None = None
    top = 0.0
    broken = []
    path = path_of(lineage) if lineage is not None else None
    for parser in parsers:
        try:
            by_path = getattr(parser, "sniff_path", None)
            refuses = getattr(parser, "not_for", None)
            if refuses is not None and path is not None and refuses(path):
                continue
            score = parser.sniff(head, name)
            if by_path is not None and path is not None:
                score = max(score, by_path(head, path))
            # NaN fails the comparison, and so does what is no number (it raises).
            if isinstance(score, bool) or not 0.0 <= score <= 1.0:
                raise ValueError(f"{score!r} is no score")
            score = float(score)
        except Exception:
            broken.append(parser.name)
            continue
        if score > top:
            best, top = parser, score
    return Choice(best, top, tuple(broken))


def stream_name(lineage: str) -> str:
    """The file name in a lineage: what follows the last ``/`` of the last member. It is in the
    escaped spelling of the lineage ("%21" for "!"), which leaves extensions as they are."""
    return lineage.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
