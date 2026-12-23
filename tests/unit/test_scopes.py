"""Pinned Trivy behavioral comparisons plus conservative unsupported cases."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ignoredebt.matcher import evaluate_rules
from ignoredebt.models import Finding, IgnoreRule, SourceLocation, TargetCoverage, Verdict
from ignoredebt.parsers.ignore_yaml import parse_ignore_file
from ignoredebt.parsers.trivy_json import TrivyReportError, parse_trivy_report
from ignoredebt.scopes import ScopeError, parse_purl, path_matches

ORACLE = json.loads(
    (Path(__file__).parents[1] / "fixtures/scopes/trivy077-oracle.json").read_text()
)


@pytest.mark.parametrize("case", ORACLE["cases"], ids=lambda case: case["name"])
def test_matches_actual_trivy_convert_decisions(tmp_path: Path, case: dict) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text(json.dumps({"vulnerabilities": [case["rule"]]}))
    rules = parse_ignore_file(path)
    assert rules[0].is_supported
    result = evaluate_rules(
        rules, [TargetCoverage("web", True, findings=(Finding(**case["finding"]),))]
    )
    expected = Verdict.STILL_MATCHED if case["trivy_match"] else Verdict.UNMATCHED_IN_SCOPE
    assert result.decisions[0].verdict == expected
    assert result.exit_code == (0 if case["trivy_match"] else 1)


@pytest.mark.parametrize(
    "field,value",
    [
        ("purls", "pkg:npm/foo"),
        ("purls", [123]),
        ("purls", ["not-a-purl"]),
        ("purls", ["pkg:npm/ foo"]),
        ("purls", ["pkg:npm/foo?arch=a&arch=b"]),
        ("purls", ["pkg:npm/foo%zz"]),
        ("purls", ["pkg:unknown/foo"]),
        ("paths", "foo/*"),
        ("paths", [123]),
        ("paths", ["foo/[a-c]"]),
        ("paths", ["foo/[!a]"]),
        ("paths", ["foo/[ab"]),
        ("paths", ["foo/[a\\b]"]),
        ("paths", ["foo/{a,b}"]),
        ("paths", ["foo/**bar"]),
        ("paths", ["foo\\bar"]),
        ("paths", ["x" * 1025]),
    ],
)
def test_invalid_or_unsupported_rules_never_produce_candidates(
    tmp_path: Path, field: str, value: object
) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text(json.dumps({"vulnerabilities": [{"id": "DEMO", field: value}]}))
    result = evaluate_rules(parse_ignore_file(path), [TargetCoverage("web", True)])
    assert result.decisions[0].verdict == Verdict.UNSUPPORTED
    assert result.exit_code == 2 and result.review_candidates == 0


def test_duplicates_keep_independent_combined_scopes(tmp_path: Path) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text("""vulnerabilities:
  - id: DEMO
    purls: ["pkg:npm/foo"]
    paths: [app/**]
  - id: DEMO
    purls: ["pkg:npm/foo"]
    paths: [other/**]
""")
    rules = parse_ignore_file(path)
    assert [rule.location.line for rule in rules] == [2, 5]
    result = evaluate_rules(
        rules,
        [
            TargetCoverage(
                "web",
                True,
                findings=(
                    Finding(
                        "DEMO",
                        "web",
                        pkg_purl="pkg:npm/foo@1",
                        artifact_target="app/package-lock.json",
                    ),
                ),
            )
        ],
    )
    assert [item.verdict for item in result.decisions] == [
        Verdict.STILL_MATCHED,
        Verdict.UNMATCHED_IN_SCOPE,
    ]


@pytest.mark.parametrize("purl", ["not-a-purl", "", "pkg:unknown/foo"])
def test_unresolved_finding_purl_cannot_create_removal_candidate(purl: str) -> None:
    rule = IgnoreRule("DEMO", SourceLocation("ignore.yaml", 2), purls=("pkg:npm/foo",))
    result = evaluate_rules(
        [rule], [TargetCoverage("web", True, findings=(Finding("DEMO", "web", pkg_purl=purl),))]
    )
    assert result.decisions[0].verdict == Verdict.INCOMPLETE
    assert result.exit_code == 2 and result.review_candidates == 0


def test_package_path_is_extracted_separately_from_result_target(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "Results": [
                    {
                        "Target": "archive.jar",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "DEMO",
                                "PkgPath": "lib/component.jar",
                                "PkgIdentifier": {"PURL": "pkg:maven/org.acme/foo@1"},
                            }
                        ],
                    }
                ],
            }
        )
    )
    finding = parse_trivy_report(path, "web")[0]
    assert finding.pkg_path == "lib/component.jar"
    assert finding.artifact_target == "archive.jar"


@pytest.mark.parametrize("field,value", [("Target", []), ("PkgPath", []), ("PURL", 5)])
def test_malformed_scope_metadata_rejects_report(tmp_path: Path, field: str, value: object) -> None:
    vuln = {"VulnerabilityID": "DEMO", "PkgPath": "lib/foo"}
    row = {"Target": "app", "Vulnerabilities": [vuln]}
    if field == "Target":
        row[field] = value
    elif field == "PURL":
        vuln["PkgIdentifier"] = {"PURL": value}
    else:
        vuln[field] = value
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"SchemaVersion": 2, "Results": [row]}))
    with pytest.raises(TrivyReportError):
        parse_trivy_report(path, "web")


def test_simple_class_with_unresolved_finding_path_remains_incomplete() -> None:
    rule = IgnoreRule("DEMO", SourceLocation("ignore.yaml", 2), paths=("app/file[ab].json",))
    result = evaluate_rules(
        [rule],
        [
            TargetCoverage(
                "web", True, findings=(Finding("DEMO", "web", artifact_target="x" * 4097),)
            )
        ],
    )
    assert result.decisions[0].verdict == Verdict.INCOMPLETE
    assert result.exit_code == 2 and result.review_candidates == 0


def test_class_does_not_widen_to_another_segment() -> None:
    assert path_matches("app/file[ab].json", "app/fileb.json")
    assert not path_matches("app/file[ab].json", "app/sub/filea.json")


def test_supported_glob_has_bounded_nonrecursive_evaluation() -> None:
    assert path_matches("**/" * 30 + "*.json", "/".join(["x"] * 100) + "/file.json")
    with pytest.raises(ScopeError):
        path_matches("**", "x" * 4097)
    with pytest.raises(ScopeError):
        parse_purl("pkg:npm/" + "x" * 4097)
