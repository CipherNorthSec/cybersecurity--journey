
import ipaddress
import math
import statistics
import tempfile
import time
import tracemalloc

from datetime import datetime, timedelta
from pathlib import Path


from security_log_analyzer import process_logs, analyze_events


# ==================================================
# BENCHMARK CONFIGURATION
# ==================================================

# Larger datasets, with out-of-order timestamps.
SCALE_EVENT_COUNTS = [
    250_000,
    500_000,
    1_000_000
]

# Separate test for many distinct entities.
HIGH_CARDINALITY_EVENT_COUNT = 100_000

STANDARD_USERNAME_COUNT = 1_000
STANDARD_IP_COUNT = 500

HIGH_CARDINALITY_USERNAME_COUNT = 25_000
HIGH_CARDINALITY_IP_COUNT = 20_000

TIMING_RUNS = 3

BASE_TIMESTAMP = datetime(2026, 1, 1, 0, 0, 0)

# Valid IPv4 starting address.
BASE_IP_INTEGER = int(ipaddress.IPv4Address("192.0.2.1"))


# ==================================================
# GENERATE DETERMINISTIC OUT-OF-ORDER INDEXES
# ==================================================

def get_permutation_multiplier(event_count):
    """
    Find a multiplier that produces a permutation of all indexes.

    Using a multiplier relatively prime to event_count ensures
    that every event index is represented exactly once.
    """

    multiplier = 7_919

    while math.gcd(multiplier, event_count) != 1:
        multiplier += 1

    return multiplier


# ==================================================
# GENERATE SYNTHETIC LOG FILE
# ==================================================

def generate_test_log(
    file_path,
    event_count,
    username_count,
    ip_count
):
    """
    Generate valid synthetic logs with deliberately out-of-order
    timestamps.

    The timestamps are a permutation of sequential timestamps,
    so the analyzer must restore chronological order.
    """

    multiplier = get_permutation_multiplier(event_count)

    with open(file_path, "w", encoding="utf-8") as log_file:

        for index in range(event_count):

            timestamp_index = (
                index * multiplier
            ) % event_count

            timestamp = (
                BASE_TIMESTAMP +
                timedelta(seconds=timestamp_index)
            ).strftime("%Y-%m-%d %H:%M:%S")

            username = (
                f"user_{index % username_count:06d}"
            )

            ip_integer = (
                BASE_IP_INTEGER + (index % ip_count)
            )

            ip_address = str(
                ipaddress.IPv4Address(ip_integer)
            )

            # Generate a mixture of successful and failed logins.
            if index % 5 == 0:
                event_type = "login_success"
            else:
                event_type = "login_failed"

            log_file.write(
                f"{timestamp}|"
                f"user={username}|"
                f"event={event_type}|"
                f"ip={ip_address}\n"
            )


# ==================================================
# RUN ONE TIMED BENCHMARK
# ==================================================

def run_timed_benchmark(file_path, expected_event_count):
    """Measure processing and analysis separately."""

    processing_start = time.perf_counter()

    valid_events, invalid_records = process_logs(file_path)

    processing_end = time.perf_counter()

    analysis_start = time.perf_counter()

    results = analyze_events(valid_events, invalid_records)

    analysis_end = time.perf_counter()

    if invalid_records:
        raise RuntimeError(
            f"Found {len(invalid_records)} invalid records."
        )

    if len(valid_events) != expected_event_count:
        raise RuntimeError(
            f"Expected {expected_event_count:,} events, "
            f"but processed {len(valid_events):,}."
        )

    if results["total_events"] != expected_event_count:
        raise RuntimeError(
            "Analyzer returned an unexpected event count."
        )

    return {
        "processing_time": processing_end - processing_start,
        "analysis_time": analysis_end - analysis_start,
        "total_time": analysis_end - processing_start
    }


# ==================================================
# MEASURE MEMORY USAGE
# ==================================================

def measure_memory_usage(file_path, expected_event_count):
    """Measure Python-tracked memory during processing and analysis."""

    tracemalloc.start()

    try:
        valid_events, invalid_records = process_logs(file_path)

        if invalid_records:
            raise RuntimeError(
                "Invalid records encountered during memory testing."
            )

        if len(valid_events) != expected_event_count:
            raise RuntimeError(
                "Unexpected event count during memory testing."
            )

        _, processing_peak = tracemalloc.get_traced_memory()

        tracemalloc.reset_peak()

        results = analyze_events(valid_events, invalid_records)

        _, analysis_peak = tracemalloc.get_traced_memory()

        if results["total_events"] != expected_event_count:
            raise RuntimeError(
                "Unexpected analyzer result during memory testing."
            )

        return {
            "processing_peak_mb": (
                processing_peak / (1024 * 1024)
            ),
            "analysis_peak_mb": (
                analysis_peak / (1024 * 1024)
            )
        }

    finally:
        tracemalloc.stop()


# ==================================================
# RUN ONE COMPLETE TEST SCENARIO
# ==================================================

def run_scenario(
    benchmark_directory,
    scenario_name,
    event_count,
    username_count,
    ip_count
):

    print("\n" + "=" * 70)
    print(f"SCENARIO: {scenario_name}")
    print("=" * 70)

    print(f"Events: {event_count:,}")
    print(f"Distinct usernames available: {username_count:,}")
    print(f"Distinct IP addresses available: {ip_count:,}")
    print("Timestamp order: deliberately out of chronological order")

    file_path = (
        benchmark_directory /
        f"benchmark_{event_count}_{username_count}_{ip_count}.txt"
    )

    # ----------------------------------------------
    # GENERATE DATASET
    # ----------------------------------------------

    print("\nGenerating synthetic log file...")

    generation_start = time.perf_counter()

    generate_test_log(
        file_path,
        event_count,
        username_count,
        ip_count
    )

    generation_end = time.perf_counter()

    file_size_mb = (
        file_path.stat().st_size / (1024 * 1024)
    )

    print(f"File size: {file_size_mb:.2f} MB")

    print(
        f"Generation time: "
        f"{generation_end - generation_start:.3f} seconds"
    )

    # ----------------------------------------------
    # TIMING MEASUREMENTS
    # ----------------------------------------------

    processing_times = []
    analysis_times = []
    total_times = []

    print("\nRunning timing measurements...")

    for run_number in range(1, TIMING_RUNS + 1):

        measurements = run_timed_benchmark(
            file_path,
            event_count
        )

        processing_times.append(
            measurements["processing_time"]
        )

        analysis_times.append(
            measurements["analysis_time"]
        )

        total_times.append(
            measurements["total_time"]
        )

        print(
            f"Run {run_number}: "
            f"processing "
            f"{measurements['processing_time']:.3f}s | "
            f"analysis "
            f"{measurements['analysis_time']:.3f}s | "
            f"total "
            f"{measurements['total_time']:.3f}s"
        )

    median_processing = statistics.median(processing_times)
    median_analysis = statistics.median(analysis_times)
    median_total = statistics.median(total_times)

    # ----------------------------------------------
    # MEMORY MEASUREMENT
    # ----------------------------------------------

    print("\nMeasuring memory usage...")

    memory_results = measure_memory_usage(
        file_path,
        event_count
    )

    # ----------------------------------------------
    # DISPLAY RESULTS
    # ----------------------------------------------

    print("\nSCENARIO RESULTS")
    print("-" * 70)

    print(f"Events successfully processed: {event_count:,}")

    print(
        f"Median processing time: "
        f"{median_processing:.3f} seconds"
    )

    print(
        f"Median analysis time: "
        f"{median_analysis:.3f} seconds"
    )

    print(
        f"Median total time: "
        f"{median_total:.3f} seconds"
    )

    print(
        f"Processing memory peak: "
        f"{memory_results['processing_peak_mb']:.2f} MB"
    )

    print(
        f"Analysis memory peak: "
        f"{memory_results['analysis_peak_mb']:.2f} MB"
    )

    return {
        "scenario": scenario_name,
        "events": event_count,
        "file_size_mb": file_size_mb,
        "processing_seconds": median_processing,
        "analysis_seconds": median_analysis,
        "total_seconds": median_total,
        "processing_memory_mb": memory_results["processing_peak_mb"],
        "analysis_memory_mb": memory_results["analysis_peak_mb"]
    }


# ==================================================
# MAIN BENCHMARK
# ==================================================

def run_benchmark():

    print("\n" + "=" * 70)
    print("CIPHERNORTH SECURITY LOG ANALYZER")
    print("ADVANCED PERFORMANCE BENCHMARK")
    print("=" * 70)

    print("\nBenchmark configuration")
    print("-" * 70)

    print(f"Timing runs per scenario: {TIMING_RUNS}")
    print("Timestamp ordering: out of chronological order")
    print("Memory measurement: tracemalloc")
    print("Production analyzer: unchanged")

    print("\nPlanned scenarios:")

    for count in SCALE_EVENT_COUNTS:
        print(f"  - {count:,} events")

    print(
        f"  - {HIGH_CARDINALITY_EVENT_COUNT:,} events "
        "with high entity diversity"
    )

    print(
        "\nWARNING: The million-event scenario may require "
        "substantial time and memory."
    )

    results = []

    with tempfile.TemporaryDirectory(
        prefix="ciphernorth_advanced_benchmark_"
    ) as temporary_directory:

        benchmark_directory = Path(temporary_directory)

        # ------------------------------------------
        # LARGE DATASET SCENARIOS
        # ------------------------------------------

        for event_count in SCALE_EVENT_COUNTS:

            result = run_scenario(
                benchmark_directory=benchmark_directory,
                scenario_name=(
                    f"OUT-OF-ORDER SCALE TEST: {event_count:,} EVENTS"
                ),
                event_count=event_count,
                username_count=STANDARD_USERNAME_COUNT,
                ip_count=STANDARD_IP_COUNT
            )

            results.append(result)

        # ------------------------------------------
        # HIGH-CARDINALITY SCENARIO
        # ------------------------------------------

        result = run_scenario(
            benchmark_directory=benchmark_directory,
            scenario_name="HIGH-CARDINALITY TEST",
            event_count=HIGH_CARDINALITY_EVENT_COUNT,
            username_count=HIGH_CARDINALITY_USERNAME_COUNT,
            ip_count=HIGH_CARDINALITY_IP_COUNT
        )

        results.append(result)

    # ----------------------------------------------
    # FINAL SUMMARY
    # ----------------------------------------------

    print("\n" + "=" * 70)
    print("ADVANCED BENCHMARK SUMMARY")
    print("=" * 70)

    print(
        f"{'Scenario':<30}"
        f"{'Events':>12}"
        f"{'Processing':>13}"
        f"{'Analysis':>12}"
        f"{'Total':>12}"
    )

    print("-" * 79)

    for result in results:

        print(
            f"{result['scenario'][:29]:<30}"
            f"{result['events']:>12,}"
            f"{result['processing_seconds']:>12.3f}s"
            f"{result['analysis_seconds']:>11.3f}s"
            f"{result['total_seconds']:>11.3f}s"
        )

    print("\nAll scenarios completed successfully.")

    print(
        "Temporary benchmark files were deleted. "
        "Production source and test files were not modified."
    )

    print("\n" + "=" * 70)
    print("CIPHERNORTH ADVANCED BENCHMARK COMPLETE")
    print("=" * 70)


# ==================================================
# PROGRAM ENTRY POINT
# ==================================================

if __name__ == "__main__":
    run_benchmark()
