"""Collect the auxiliary views during the same streaming read as diagnosis."""

from pathlib import Path

from .bluetooth_samples import (
    MARKERS as SAMPLE_MARKERS,
    SampleResults,
    SampleScan,
    is_notification_line,
)
from .connection_timing import (
    ConnectionAttempts,
    TIMING_CONTEXT,
    TIMING_MARKERS,
    TimingResults,
)
from .ingestion import scan_text_file
from .indexing import regex_search
from .link_diagnostics import negative_match, payload_match
from .log_scan import candidate_lines, trace_time_parser
from .notification_events import notification_header


TABLE_MARKERS = (*SAMPLE_MARKERS, *TIMING_MARKERS)
timing_match = regex_search(TIMING_CONTEXT)


class TableFile:
    def __init__(self, path):
        self.samples = SampleScan(path)
        self.attempts = ConnectionAttempts(path)

    def observe(self, number, raw, lower, event, event_lower, time):
        self.samples.observe(number, raw, time, lower, event)
        if (
            time is not None
            and timing_match(event, event_lower)
            and not negative_match(event, event_lower)
        ):
            self.attempts.observe(number, event, time)


class LogTables:
    def __init__(self):
        self.samples = SampleResults()
        self.timings = TimingResults()

    def add(self, file):
        self.samples.add(file.samples.finish())
        self.timings.add(file.attempts.finish())

    def result(self, errors):
        return {
            "samples": self.samples.result(errors),
            "timings": self.timings.result(errors),
        }


def read_log_tables(paths, progress):
    tables, errors = LogTables(), []
    for index, path in enumerate(paths, 1):
        progress(index, len(paths), Path(path).name)
        try:
            parse_time = trace_time_parser(path)

            def scan(stream):
                file = TableFile(path)
                for number, raw in candidate_lines(stream, TABLE_MARKERS):
                    lower = raw.lower()
                    event = (
                        notification_header(raw)
                        if is_notification_line(raw, lower)
                        else raw
                    )
                    event_lower = lower if event is raw else event.lower()
                    if not payload_match(event, event_lower):
                        file.observe(
                            number, raw, lower, event, event_lower, parse_time(raw)
                        )
                return file

            found = scan_text_file(path, scan)
            if found is not None:
                tables.add(found)
        except OSError as exc:
            errors.append(f"{Path(path).name}：{exc}")
    return tables.result(errors)
