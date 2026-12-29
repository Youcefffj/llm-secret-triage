import json
import shutil

import pytest

from secret_triage.models import Candidate
from secret_triage.scanners import betterleaks

# the real binary is optional: everything but the last tests runs on a hand-made report
needs_betterleaks = pytest.mark.skipif(
    shutil.which("betterleaks") is None, reason="betterleaks not installed"
)


# one finding as betterleaks reports it on the n-th text, reduced to the fields we read
def finding(index, line, secret, rule="password-assignment") -> dict:
    return {
        "File": f"/tmp/secret-triage-x/{index}.txt",
        "StartLine": line,
        "RuleID": rule,
        "Secret": secret,
        "Match": f"password={secret}",
    }


def report(*findings) -> str:
    return json.dumps(list(findings))


def test_a_finding_becomes_a_candidate_with_100_chars_on_each_side():
    text = "a" * 300 + "password=Welcome1!" + "b" * 300
    documents = [("share/notes.txt", text)]

    (candidate,) = betterleaks.parse_report(report(finding(0, 1, "Welcome1!")), documents)

    assert (candidate.path, candidate.line, candidate.match) == ("share/notes.txt", 1, "Welcome1!")
    assert candidate.rule == "password-assignment"
    assert (candidate.detector, candidate.source) == ("betterleaks", "filesystem")
    assert candidate.label is None
    assert candidate.context == "a" * 91 + "password=Welcome1!" + "b" * 100


def test_the_context_stops_at_the_edges_of_the_text():
    documents = [("acces.txt", "password=Welcome1!\nsecond line")]
    (candidate,) = betterleaks.parse_report(report(finding(0, 1, "Welcome1!")), documents)
    assert candidate.context == "password=Welcome1!\nsecond line"


def test_the_value_is_taken_on_its_own_line_when_it_appears_twice():
    text = "old: Welcome1!\n" + "x" * 200 + "\npassword: Welcome1!\nport: 22"
    (candidate,) = betterleaks.parse_report(report(finding(0, 3, "Welcome1!")), [("a.txt", text)])
    assert candidate.context.endswith("password: Welcome1!\nport: 22")


def test_findings_go_back_to_the_file_they_came_from():
    documents = [("share/a.txt", "pwd: Soleil2024"), ("share/b.txt", "pwd: Hiver-2023")]
    candidates = betterleaks.parse_report(
        report(finding(1, 1, "Hiver-2023"), finding(0, 1, "Soleil2024")), documents
    )
    assert [(c.path, c.match) for c in candidates] == [
        ("share/a.txt", "Soleil2024"),
        ("share/b.txt", "Hiver-2023"),
    ]


def test_two_rules_on_the_same_value_give_one_candidate():
    documents = [(".env", "DB_PASSWORD=Xk9vT2qLm8Rp4Zw7")]
    candidates = betterleaks.parse_report(
        report(
            finding(0, 1, "Xk9vT2qLm8Rp4Zw7"),
            finding(0, 1, "Xk9vT2qLm8Rp4Zw7", rule="generic-api-key"),
        ),
        documents,
    )
    assert len(candidates) == 1


def test_of_two_rules_seeing_the_same_password_the_one_without_quotes_is_kept():
    documents = [("a.txt", "Password: “Welcome3!” and pin: 4826-Alpha")]
    candidates = betterleaks.parse_report(
        report(
            finding(0, 1, "“Welcome3!”", rule="generic-password"),
            finding(0, 1, "Welcome3!"),
            finding(0, 1, "4826-Alpha", rule="generic-password"),
        ),
        documents,
    )
    assert [(c.rule, c.match) for c in candidates] == [
        ("password-assignment", "Welcome3!"),
        ("generic-password", "4826-Alpha"),
    ]


def test_betterleaks_is_never_asked_to_try_a_key_nor_to_read_rules_from_the_share(
    monkeypatch, tmp_path
):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        return type("Done", (), {"returncode": 0, "stdout": "[]", "stderr": ""})()

    monkeypatch.setattr(betterleaks, "find_binary", lambda: "betterleaks")
    monkeypatch.setattr(betterleaks.subprocess, "run", run)
    betterleaks.scan([("a.txt", "x")])
    betterleaks.scan_git(tmp_path, "repo")
    for command in commands:
        assert not any(arg.startswith(("--validation", "--unsafe")) for arg in command)
        assert command[command.index("--config") + 1].endswith("betterleaks.toml")


def test_a_value_the_text_does_not_hold_falls_back_to_the_match():
    (candidate,) = betterleaks.parse_report(report(finding(0, 4, "Welcome1!")), [("a.txt", "")])
    assert candidate.context == "password=Welcome1!"


def test_an_empty_report_gives_nothing():
    assert betterleaks.parse_report("[]", []) == []


def test_a_missing_betterleaks_says_where_to_get_it(monkeypatch):
    monkeypatch.setattr(betterleaks.shutil, "which", lambda name: None)
    with pytest.raises(betterleaks.BetterleaksError, match="releases"):
        betterleaks.scan([("a.txt", "password=Welcome1!")])


def found(*texts: str) -> set[str]:
    documents = [(f"doc{index}", text) for index, text in enumerate(texts)]
    return {candidate.match for candidate in betterleaks.scan(documents)}


# made-up passwords, written the way people leave them on a share
@needs_betterleaks
def test_betterleaks_finds_the_passwords_people_write_down():
    assert found(
        '$user = "svc_backup"\n$password = "Welcome1!"\n',
        "DB_PASSWORD=Soleil2024\nSMTP_PASS=Hiver-2023\n",
        "login : admin\nmot de passe : Marseille13!\nMDP wifi: Bonjour2025\n",
        '{"user": "svc", "password": "Lyon-69007"}\n',
        'connectionString="Server=db;Password=Pa55w0rd;"\n',
    ) == {"Welcome1!", "Soleil2024", "Hiver-2023", "Marseille13!", "Bonjour2025", "Lyon-69007",
          "Pa55w0rd"}


# French words between the label and its value, Word's quotes, an arrow for a colon
@needs_betterleaks
def test_a_label_with_words_quotes_or_an_arrow_is_found():
    assert found(
        "le mot de passe Wi-Fi invité est : Bienvenue-7781\nMot de passe générique : Rentree2024\n",
        "Mot de passe : « Marseille13 »\nPassword: “Welcome3!”\n",
        "Mot de passe -> Soleil2024\nPassword → Hiver-2025\nMDP – Lyon69007\n",
        "Code d'accès : 4826-Alpha\npw: Welcome6!\nMDP srv.local : Nantes44\n",
    ) == {"Bienvenue-7781", "Rentree2024", "Marseille13", "Welcome3!", "Soleil2024", "Hiver-2025",
          "Lyon69007", "4826-Alpha", "Welcome6!", "Nantes44"}


@needs_betterleaks
def test_a_password_said_in_a_sentence_is_found():
    assert found(
        "Ton mot de passe provisoire est Bienvenue2024 et il faudra le changer.\n",
        "the admin password for the NAS is Nas-Admin-77\nLe mdp reste Paris2022 jusqu'à lundi\n",
    ) == {"Bienvenue2024", "Nas-Admin-77", "Paris2022"}


# a sentence about passwords, not giving one; a label whose sentence ended before the
# colon; "passé", which starts like pass; a comparison
@needs_betterleaks
def test_sentences_about_passwords_are_left_alone():
    assert found(
        "Le mot de passe est changé tous les mois.\nthe password is stored in the vault\n",
        "password is 12 characters long\nle mot de passe est valable 90 jours\n",
        "Donnez un compte et son mot de passe. Rien n'est monté : chaque fichier est lu.\n",
        "je suis passé de l’analyse à la conception : comprendre les attaques\n",
        "if ((id==id1) & (mdp==mdp1)) {\n",
    ) == set()


# what a table looks like once extracted: the label and the value in two cells
@needs_betterleaks
def test_a_password_in_the_next_cell_is_found():
    assert found("Password | Welcome1! | prod\n", "Mot de passe\tSoleil2024\n") == {
        "Welcome1!",
        "Soleil2024",
    }


@needs_betterleaks
def test_a_password_inside_a_url_is_found():
    assert found(
        "postgres://admin:Soleil2024@db:5432/app\n",
        "git clone https://svc_build:Hiver-2023@git.intranet.local/app.git\n",
    ) == {"Soleil2024", "Hiver-2023"}


# pwd, mdp and pass only count as a label of their own, not inside another word
@needs_betterleaks
def test_the_rules_leave_lookalikes_alone():
    assert found(
        "bypass = enabled\ncmdpath=/usr/local/bin\ncompass: north-east\n"
        "password: <your-password>\n",
        "see https://example.com/12:30@x and git@github.com:org/repo.git, ssh://git@host/repo\n",
    ) == set()


@needs_betterleaks
def test_nothing_is_left_in_the_temporary_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(betterleaks.tempfile, "tempdir", None)  # re-read TMPDIR
    betterleaks.scan([("a.txt", "password=Welcome1!")])
    assert list(tmp_path.iterdir()) == []


@needs_betterleaks
def test_the_wide_net_finds_a_password_with_no_label_and_leaves_hashes_paths_and_files():
    candidates = betterleaks.scan([(
        "doc0",
        "Gmail  jean.dupont  Soleil2024\nWifi bureau Bienvenue-7781.\n"
        "a3f5c9d2e1b4a7f6c3d2e1f0a9b8c7d6 rapport2024.docx C:\\Users\\jean\\x9 "
        "jean.dupont@corp.fr https://intranet.local/p4ge?id=77 d’accès Rentree\n"
        "jeton K7#vQ9!mR2$wX4\n",
    )])
    assert {(c.rule, c.match) for c in candidates} == {
        ("password-shaped", "Soleil2024"),
        ("password-shaped", "Bienvenue-7781"),  # the dot ending the sentence left out
        ("random-string", "K7#vQ9!mR2$wX4"),
    }


def test_in_a_data_file_the_wide_net_is_left_out_and_the_other_rules_stay():
    def found(path, rule, value, line):
        return Candidate(f"{path}{line}", "betterleaks", "filesystem", path, line, rule, value, "")

    limit = betterleaks.WIDE_NET_PER_FILE
    data = [found("data.csv", "password-shaped", f"E{n:07d}x", n) for n in range(limit + 1)]
    data.append(found("data.csv", "password-assignment", "Soleil2024", limit + 5))
    notes = [found("notes.txt", "password-shaped", f"Code{n:04d}", n) for n in range(limit)]
    kept = betterleaks._one_each(data + notes)
    assert [c.match for c in kept if c.path == "data.csv"] == ["Soleil2024"]
    assert len([c for c in kept if c.path == "notes.txt"]) == limit  # at the limit, all stay


@needs_betterleaks
def test_a_town_called_pass_in_a_table_is_no_label():
    candidates = betterleaks.scan([(
        "doc0",
        "OR | JOSEPHINE | GRANTS PASS | 97528 | 0\nE0014544|by-pass|bypass|\n"
        "Login | Password | Welcome1!\npass: Soleil2024\n",
    )])
    assert {(c.rule, c.match) for c in candidates if c.rule == "password-assignment"} == {
        ("password-assignment", "Welcome1!"),
        ("password-assignment", "Soleil2024"),
    }


@needs_betterleaks
def test_the_wide_net_takes_a_dollar_ending_a_word_and_leaves_variables_and_numbers():
    candidates = betterleaks.scan([(
        "doc0",
        "file server: admin / Liberty$\n$HOMEDIR ${DB_PASS} 1.433646e+03 -0.119537E-08\n",
    )])
    assert {(c.rule, c.match) for c in candidates} == {("password-shaped", "Liberty$")}


@needs_betterleaks
def test_a_value_beside_its_label_is_the_label_rules_not_the_wide_nets():
    (candidate,) = betterleaks.scan([("doc0", "mot de passe : Marseille13!\n")])
    assert (candidate.rule, candidate.match) == ("password-assignment", "Marseille13!")
