import json
import re
import subprocess
import unittest
import uuid

import generate

BASE = '''
title = "T"
subtitle = ["s"]
svg_title = "T"
svg_desc = "d"
pitch = 185

[[participant]]
id = "a"
label = "A"
stereo = "«a»"
kind = "untrusted"

[[participant]]
id = "b"
label = "B"
stereo = "«b»"
kind = "trusted"

[[step]]
label = "first"
kind = "call"
from = "a"
to = "b"
evidence = "crates/maknae-kernel/src/task.rs"

[[step]]
label = "second"
kind = "reply"
from = "b"
to = "a"
evidence = "crates/maknae-kernel/src/task.rs"
'''

LIVE = BASE.replace('kind = "call"', 'kind = "call"\nstatus = "live"').replace(
    'kind = "reply"', 'kind = "reply"\nstatus = "live"')


THIRD = '''
[[step]]
label = "third"
kind = "call"
from = "a"
to = "b"
evidence = "crates/maknae-kernel/src/task.rs"
'''


def ids(toml_text: str) -> str:
    """Give every step an id s1, s2, …"""
    parts = toml_text.split("[[step]]\n")
    return "[[step]]\n".join([parts[0]] + [f'id = "s{n}"\n' + t for n, t in enumerate(parts[1:], 1)])


def frag(operator="loop", guard="until done", first="s1", last="s2", **extra) -> str:
    rows = [f'operator = "{operator}"', f'guard = "{guard}"', f'first = "{first}"', f'last = "{last}"']
    rows += [f"{k} = {v}" for k, v in extra.items()]
    return "\n[[fragment]]\n" + "\n".join(rows) + "\n"


def frag_rects(svg: str) -> dict:
    out = {}
    for m in re.finditer(r'<rect data-frag="(\d+)" x="([-\d.]+)" y="([-\d.]+)" '
                         r'width="([-\d.]+)" height="([-\d.]+)"', svg):
        out[int(m.group(1))] = tuple(float(v) for v in m.groups()[1:])
    return out


def text_y(svg: str, content: str) -> float:
    return float(re.search(r'<text x="[-\d.]+" y="([-\d.]+)"[^>]*>' + re.escape(content), svg).group(1))


def render(toml_text: str) -> str:
    path = generate.OUT / f"_t_{uuid.uuid4().hex}.toml"
    path.write_text(toml_text)
    try:
        return generate.sequence(path.name)
    finally:
        path.unlink()


def exits(test, toml_text, fragment: str):
    with test.assertRaises(SystemExit) as cm:
        render(toml_text)
    test.assertIn(fragment, str(cm.exception))


def on_step(toml_text: str, n: int, extra: str) -> str:
    """Insert `extra` lines into the n-th (1-based) [[step]] table."""
    parts = toml_text.split("[[step]]\n")
    parts[n] = extra + "\n" + parts[n]
    return "[[step]]\n".join(parts)


class StepIds(unittest.TestCase):
    def test_base_renders(self):
        self.assertTrue(render(BASE).startswith("<svg"))

    def test_step_id_must_match_pattern(self):
        exits(self, on_step(BASE, 1, 'id = "Bad_Id"'), "id 'Bad_Id' must match")

    def test_step_id_partial_match_exits(self):
        exits(self, on_step(BASE, 1, 'id = "a_b"'), "id 'a_b' must match")

    def test_step_id_not_a_string_exits(self):
        exits(self, on_step(BASE, 1, "id = 5"), "id 5 must match")

    def test_unknown_step_kind_exits(self):
        exits(self, BASE.replace('kind = "call"', 'kind = "Ref"'), "unknown kind 'Ref'")

    def test_step_kind_list_exits(self):
        exits(self, BASE.replace('kind = "call"', 'kind = ["x"]'), "unknown kind ['x']")

    def test_missing_step_kind_exits(self):
        exits(self, BASE.replace('kind = "call"\n', ""), "unknown kind None")

    def test_duplicate_step_id_exits(self):
        t = on_step(on_step(BASE, 1, 'id = "x"'), 2, 'id = "x"')
        exits(self, t, "duplicate step id 'x'")

    def test_ids_do_not_render(self):
        self.assertNotIn("zzq-marker", render(on_step(BASE, 1, 'id = "zzq-marker"')))


class MalformedInput(unittest.TestCase):
    def test_toml_syntax_error_exits_naming_the_file(self):
        exits(self, "precondition =\n" + BASE, "is not valid TOML")

    def test_step_without_label_exits(self):
        exits(self, BASE.replace('label = "first"\n', ""), "step 1: label must be a str")

    def test_call_to_unknown_participant_exits(self):
        exits(self, BASE.replace('to = "b"', 'to = "zz"', 1), "spans unknown participant 'zz'")

    def test_control_character_exits(self):
        exits(self, 'precondition = "\\u0001"\n' + BASE, "a character XML cannot carry")


class Precondition(unittest.TestCase):
    def test_precondition_not_a_string_exits(self):
        exits(self, "precondition = 5\n" + BASE, "precondition must be a str")

    def test_precondition_is_the_first_note(self):
        svg = render('precondition = "PRE-SENTINEL"\n' + on_step(BASE, 1, 'note = "STEP-NOTE"'))
        self.assertIn("Before step 1.", svg)
        self.assertLess(svg.index("PRE-SENTINEL"), svg.index("STEP-NOTE"))
        x = float(re.search(r'<text x="([\d.]+)"[^>]*>PRE-SENTINEL<', svg).group(1))
        self.assertGreater(x, 40 + 14 * 5.5)

    def test_precondition_wider_than_canvas_exits(self):
        exits(self, f'precondition = "{"x" * 400}"\n' + BASE, "precondition does not fit")


class StatusRegression(unittest.TestCase):
    def test_missing_status_still_exits(self):
        exits(self, on_step(BASE, 1, 'status = "live"'), "no status")

    def test_decided_without_adr_exits(self):
        t = on_step(on_step(BASE, 1, 'status = "decided"'), 2, 'status = "live"')
        exits(self, t, "decided cites no ADR")


class FragmentValidation(unittest.TestCase):
    def test_fragment_unknown_key_exits(self):
        exits(self, ids(BASE) + frag(colour='"x"'), "fragment 1: unknown key 'colour'")

    def test_fragment_unknown_operator_exits(self):
        exits(self, ids(BASE) + frag(operator="alt"), "operator 'alt' is not loop or opt")

    def test_fragment_empty_guard_exits(self):
        exits(self, ids(BASE) + frag(guard="  "), "guard must be a non-empty string")

    def test_fragment_unknown_end_exits(self):
        exits(self, ids(BASE) + frag(first="nope"), "first 'nope' names no step")

    def test_fragment_first_after_last_exits(self):
        exits(self, ids(BASE) + frag(first="s2", last="s1"), "comes after last")

    def test_fragments_partially_overlapping_exit(self):
        t = ids(BASE + THIRD) + frag(first="s1", last="s2") + frag(first="s2", last="s3")
        exits(self, t, "fragments 1 and 2 overlap without nesting")

    def test_fragment_missing_first_exits(self):
        exits(self, ids(BASE) + frag().replace('first = "s1"\n', ""), "first is missing or not a string")

    def test_fragment_guard_not_a_string_exits(self):
        exits(self, ids(BASE) + frag().replace('guard = "until done"', "guard = 3"),
              "guard is missing or not a string")

    def test_fragment_evidence_without_status_still_resolves(self):
        exits(self, ids(BASE) + frag(evidence='"crates/nope/src/gone.rs"'),
              "evidence cites paths that do not resolve")

    def test_fragment_evidence_not_a_string_exits(self):
        exits(self, ids(BASE) + frag(evidence="5"), "evidence must be a str")

    def test_fragments_with_equal_ranges_exit(self):
        exits(self, ids(BASE) + frag() + frag(operator="opt"), "cover the same steps")

    def test_fragment_status_needs_marked_steps(self):
        exits(self, ids(BASE) + frag(status='"#736"', evidence='"#736"'), "needs the steps marked")

    def test_fragment_planned_status_needs_issue_in_evidence(self):
        exits(self, ids(LIVE) + frag(status='"#736"', evidence='"#999"'), "is not in its evidence")


class FragmentRendering(unittest.TestCase):
    def test_fragment_draws_operator_and_guard(self):
        svg = render(ids(BASE) + frag())
        self.assertIn(">loop<", svg)
        self.assertIn("[until done]", svg)

    def test_fragment_status_shows_stereotype(self):
        svg = render(ids(LIVE) + frag(operator="opt", status='"#736"', evidence='"#736"'))
        self.assertIn("«#736»", svg)

    def test_nested_fragments_sharing_a_first_step_stack_their_headers(self):
        svg = render(ids(BASE) + frag(first="s1", last="s2") + frag(operator="opt", first="s1", last="s1"))
        self.assertLess(text_y(svg, "loop<"), text_y(svg, "opt<"))
        r = frag_rects(svg)
        self.assertGreater(r[2][0], r[1][0])
        self.assertLess(r[2][0] + r[2][2], r[1][0] + r[1][2])

    def test_adjacent_fragments_do_not_overlap(self):
        svg = render(ids(BASE + THIRD) + frag(first="s1", last="s1") + frag(operator="opt", first="s2", last="s2"))
        r = frag_rects(svg)
        self.assertGreaterEqual(r[2][1], r[1][1] + r[1][3])
        self.assertLessEqual(r[2][1] + 14, text_y(svg, "2. second") - 10)

    def test_step_after_a_fragment_clears_its_bottom(self):
        svg = render(ids(BASE + THIRD) + frag(first="s1", last="s1"))
        r = frag_rects(svg)[1]
        self.assertGreaterEqual(text_y(svg, "2. second") - 12, r[1] + r[3])

    def test_nested_fragments_sharing_a_last_step_nest_their_bottoms(self):
        svg = render(ids(BASE) + frag(first="s1", last="s2") + frag(operator="opt", first="s2", last="s2"))
        r = frag_rects(svg)
        self.assertLess(r[2][1] + r[2][3], r[1][1] + r[1][3])

    def test_fragment_on_last_step_ends_above_the_legend(self):
        svg = render(ids(LIVE) + frag())
        r = frag_rects(svg)
        self.assertLess(r[1][1] + r[1][3], text_y(svg, "«live» built"))

    def test_guard_fits_bare_but_not_with_its_stereotype_exits(self):
        g = "g" * 46
        self.assertIn(f"[{g}]", render(ids(LIVE) + frag(operator="opt", guard=g)))
        exits(self, ids(LIVE) + frag(operator="opt", guard=g, status='"#736"', evidence='"#736"'),
              "guard does not fit")

    def test_guard_wider_than_its_box_exits(self):
        exits(self, ids(BASE) + frag(guard="g" * 300), "guard does not fit")

    def test_statused_and_unstatused_fragments_render_together(self):
        t = ids(LIVE) + frag() + frag(operator="opt", first="s1", last="s1", status='"#736"', evidence='"#736"')
        self.assertIn("«#736»", render(t))

    def test_no_fragment_output_unchanged(self):
        self.assertNotIn("data-frag", render(BASE))

    def test_fragment_widens_to_enclose_its_steps_text(self):
        ev = "e" * 70
        svg = render(ids(BASE.replace('evidence = "crates/maknae-kernel/src/task.rs"', f'evidence = "{ev}"', 1))
                     + frag())
        x = float(re.search(r'<text x="([-\d.]+)"[^>]*>' + ev + "<", svg).group(1))
        r = frag_rects(svg)[1]
        self.assertLessEqual(r[0], x - len(ev) * 4.6 / 2)
        self.assertGreaterEqual(r[0] + r[2], x + len(ev) * 4.6 / 2)

    def test_step_text_that_cannot_fit_its_box_exits(self):
        t = ids(BASE.replace('evidence = "crates/maknae-kernel/src/task.rs"', f'evidence = "{"e" * 75}"', 1))
        exits(self, t + frag() + frag(operator="opt", first="s1", last="s1"), "text runs past the box")

    def test_box_encloses_the_step_number_prefix(self):
        label = "w" * 60
        svg = render(ids(BASE.replace('label = "first"', f'label = "{label}"')) + frag(first="s1", last="s1"))
        x = float(re.search(r'<text x="([-\d.]+)"[^>]*>1\. ' + label + "<", svg).group(1))
        r = frag_rects(svg)[1]
        half = len("1. " + label) * 5.6 / 2
        self.assertLessEqual(r[0], x - half)
        self.assertGreaterEqual(r[0] + r[2], x + half)

    def test_box_encloses_the_open_decision_tag(self):
        t = ids(BASE).replace('label = "first"\nkind = "call"\nfrom = "a"\nto = "b"\n'
                              'evidence = "crates/maknae-kernel/src/task.rs"',
                              'label = "first"\nkind = "self"\nfrom = "a"\nto = "a"\n'
                              'evidence = "short"\ndecide = ["question?"]')
        svg = render(t + frag(last="s1", first="s1"))
        x = float(re.search(r'<text x="([-\d.]+)"[^>]*>open decision D1<', svg).group(1))
        r = frag_rects(svg)[1]
        self.assertGreaterEqual(r[0] + r[2], x + len("open decision D1") * 4.8)

    def test_loop_fill_is_drawn_behind_the_trust_boundary(self):
        bound = '\n[[boundary]]\nbefore = "b"\nleft = ""\nright = "trusted"\n'
        svg = render(ids(BASE).replace("[[participant]]", bound + "\n[[participant]]", 1) + frag())
        self.assertLess(svg.index("data-frag-fill"), svg.index('stroke-dasharray="7 4"'))

    def test_loop_is_shaded_and_opt_is_not(self):
        svg = render(ids(BASE) + frag(first="s1", last="s2") + frag(operator="opt", first="s1", last="s1"))
        self.assertEqual(svg.count("data-frag-fill"), 1)


THREE = BASE.replace("[[step]]", '''[[participant]]
id = "c"
label = "C"
stereo = "«c»"
kind = "external"

[[step]]''', 1)


def ref_step(frm="b", to="c", **extra) -> str:
    rows = ['id = "r"', 'label = "a tool call"', 'kind = "ref"', f'from = "{frm}"', f'to = "{to}"',
            'target = "generated-tool-invocation.svg"', 'evidence = "crates/maknae-kernel/src/task.rs"']
    rows += [f"{k} = {v}" for k, v in extra.items()]
    return "\n".join(rows) + "\n"


def with_ref(toml_text: str, step: str) -> str:
    """Put the ref step first, ahead of the file's own steps."""
    head, _, rest = toml_text.partition("[[step]]\n")
    return head + "[[step]]\n" + step + "\n[[step]]\n" + rest


def ref_rect(svg: str) -> tuple:
    m = re.search(r'<rect data-ref="\d+" x="([-\d.]+)" y="([-\d.]+)" width="([-\d.]+)" '
                  r'height="([-\d.]+)"', svg)
    return tuple(float(v) for v in m.groups())


class RefSteps(unittest.TestCase):
    def test_ref_needs_target(self):
        exits(self, with_ref(ids(THREE), ref_step().replace('target = "generated-tool-invocation.svg"\n', "")),
              "ref step has no target")

    def test_ref_unknown_target_exits(self):
        exits(self, with_ref(ids(THREE), ref_step().replace("generated-tool-invocation.svg", "nope.svg")),
              "ref target 'nope.svg' is not a generated product")

    def test_ref_target_not_a_string_exits(self):
        exits(self, with_ref(ids(THREE), ref_step().replace('"generated-tool-invocation.svg"', "5")),
              "target must be a str")

    def test_ref_takes_no_decide(self):
        exits(self, with_ref(ids(THREE), ref_step(decide='["x"]')), "a ref step takes no decide")

    def test_ref_from_or_to_unknown_exits(self):
        exits(self, with_ref(ids(THREE), ref_step(frm="zz")), "spans unknown participant 'zz'")

    def test_ref_draws_tag_label_and_target(self):
        svg = render(with_ref(ids(THREE), ref_step()))
        self.assertIn(">ref<", svg)
        self.assertIn("a tool call", svg)
        self.assertIn(">generated-tool-invocation.svg<", svg)
        self.assertEqual(svg.count("marker-end"), 2)

    def test_ref_from_right_of_to_draws_left_to_right(self):
        svg = render(with_ref(ids(THREE), ref_step(frm="b", to="a")))
        self.assertLess(ref_rect(svg)[0], 92)

    def test_fragment_may_start_on_a_ref_step(self):
        svg = render(with_ref(ids(THREE), ref_step()) + frag(first="r", last="s1"))
        f, r = frag_rects(svg)[1], ref_rect(svg)
        self.assertLessEqual(f[0], r[0])
        self.assertGreaterEqual(f[0] + f[2], r[0] + r[2])
        self.assertLessEqual(f[1] + 14, r[1])

    def test_fragment_encloses_a_ref_on_lifeline_zero(self):
        svg = render(with_ref(ids(THREE), ref_step(frm="a")) + frag(first="r", last="s1"))
        f, r = frag_rects(svg)[1], ref_rect(svg)
        self.assertLessEqual(f[0], r[0])
        self.assertGreaterEqual(f[0] + f[2], r[0] + r[2])

    def test_ref_text_wider_than_its_box_exits(self):
        exits(self, with_ref(ids(THREE), ref_step().replace("a tool call", "w" * 120)),
              "text does not fit its box")

    def test_product_names_match_main(self):
        self.assertIn("generated-task-tool-lifecycle.svg", generate.PRODUCT_NAMES)

    def test_tool_credentials_is_a_product(self):
        self.assertIn("generated-tool-credentials.svg", generate.PRODUCT_NAMES)
        self.assertTrue(generate.sequence("tool-credentials.toml").startswith("<svg"))


LIB_SH = '''
PRIVILEGED_CRATES=(k mint)
UNTRUSTED_BINS=(cli)
LOOP_CRATES=(loop)
TRUSTED_ROOTS=(d run "${PRIVILEGED_CRATES[@]}")
TRUST_CONSUMER_ALLOW=("d=k" "run=k")
SYS_CRATE="sys"
SYS_CONSUMER_ALLOW=(io helper)
'''


def closures(per_target):
    return {t: {b: (set(c), set(d)) for b, (c, d) in bins.items()} for t, bins in per_target.items()}


class TcbDerivation(unittest.TestCase):
    BINS = ["cli", "d", "helper", "run"]
    CRATES = ["helper", "io", "k", "loop", "mint", "only-d", "run", "sys"]
    DARWIN = {"d": ({"d", "k", "mint", "io", "only-d"}, {"k"}),
              "run": ({"run", "k", "mint", "io"}, {"k", "io"}),
              "cli": ({"cli", "io", "loop"}, {"io", "loop"}),
              "helper": ({"helper", "io", "sys"}, {"io"})}
    LINUX = dict(DARWIN, run=({"run", "k", "mint", "io", "helper", "sys"}, {"k", "io", "helper"}))

    def part(self):
        lists = generate.tcb_lists(LIB_SH)
        return generate.tcb_partition(lists, self.BINS, self.CRATES,
                                      closures({"aarch64-apple-darwin": self.DARWIN, "x86_64-unknown-linux-gnu": self.LINUX}))

    def test_lists_expand_array_references(self):
        lists = generate.tcb_lists(LIB_SH)
        self.assertEqual(lists["trusted_roots"], ["d", "run", "k", "mint"])
        self.assertEqual(lists["allow"], {"d": {"k"}, "run": {"k"}})
        self.assertEqual((lists["sys_crate"], lists["sys_allow"]), ("sys", ["io", "helper"]))

    def test_real_lib_sh_parses_without_unexpanded_tokens(self):
        lists = generate.tcb_lists((generate.ROOT / "ci" / "gates" / "lib.sh").read_text())
        flat = [x for v in lists.values() if isinstance(v, list) for x in v]
        self.assertFalse([x for x in flat if "$" in x or '"' in x])
        self.assertTrue(set(lists["privileged"]) <= set(lists["trusted_roots"]))

    def test_binaries_are_classified_only_by_lib_sh(self):
        p = self.part()
        self.assertEqual((p["roots"], p["untrusted"], p["unclassified"]), (["d", "run"], ["cli"], ["helper"]))

    def test_uses_is_the_direct_privileged_dependency(self):
        p = self.part()
        self.assertEqual((p["uses"]["run"], p["uses"]["cli"]), (["k"], []))

    def test_crates_fall_on_the_side_that_reaches_them(self):
        p = self.part()
        self.assertEqual(p["tcb"], ["k", "mint"])
        self.assertEqual(p["reached_by"]["mint"], ["d", "run"])
        self.assertEqual(p["supporting"], ["helper", "only-d", "sys"])
        self.assertEqual(p["shared"], ["io"])
        self.assertEqual(p["untrusted_only"], ["loop"])
        self.assertEqual(p["neither"], [])

    def test_a_target_specific_edge_is_marked_and_linked(self):
        p = self.part()
        self.assertEqual(p["tags"], {"helper": "«linux»"})
        self.assertEqual(p["linked_by"]["helper"], ["run"])

    def test_target_tag_names_the_os_or_the_triples(self):
        ts = ["aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]
        self.assertEqual(generate.target_tag(ts, ts), "")
        self.assertEqual(generate.target_tag(ts[1:], ts), "«linux»")
        self.assertEqual(generate.target_tag(ts[:1], ts), "«macos»")
        self.assertEqual(generate.target_tag(ts[1:2], ts), "«x86_64-unknown-linux-gnu»")

    def test_matrix_cells_tag_a_target_specific_reach(self):
        cl = closures({"aarch64-apple-darwin": self.DARWIN, "x86_64-unknown-linux-gnu": self.LINUX})
        cells = generate.matrix_cells(self.BINS, cl)
        self.assertEqual(cells[("io", "run")], "")
        self.assertEqual(cells[("helper", "run")], "«linux»")
        self.assertEqual(cells[("sys", "helper")], "")
        self.assertNotIn(("helper", "d"), cells)

    def test_a_binarys_own_library_is_not_a_crate_cell(self):
        p = self.part()
        cells = p["supporting"] + p["shared"] + p["untrusted_only"] + p["neither"]
        self.assertNotIn("run", cells)
        self.assertNotIn("d", cells)


class LibShRefusals(unittest.TestCase):
    def refused(self, src, *needles):
        for fn in (generate.tcb_lists, generate.gate_facts):
            with self.assertRaises(SystemExit) as cm:
                fn(src)
            for n in needles:
                self.assertIn(n, str(cm.exception))

    def test_the_fixture_and_the_real_file_parse(self):
        generate.gate_facts(LIB_SH)
        generate.gate_facts((generate.ROOT / "ci" / "gates" / "lib.sh").read_text())

    def test_an_append_is_refused(self):
        self.refused(LIB_SH + "UNTRUSTED_BINS+=(helper)\n", "UNTRUSTED_BINS", "other than NAME=")

    def test_a_multiline_array_with_a_comment_is_refused(self):
        src = LIB_SH.replace("LOOP_CRATES=(loop)", "LOOP_CRATES=(loop\n  # see (#1) here\n  other)")
        self.refused(src, "LOOP_CRATES", "no comment or continuation")

    def test_a_line_continuation_is_refused(self):
        src = LIB_SH.replace("LOOP_CRATES=(loop)", "LOOP_CRATES=(loop \\\n  other)")
        self.refused(src, "LOOP_CRATES", "no comment or continuation")

    def test_an_inline_comment_is_refused(self):
        src = LIB_SH.replace("LOOP_CRATES=(loop)", "LOOP_CRATES=(loop) # (x)")
        self.refused(src, "LOOP_CRATES", "no comment or continuation")

    def test_a_second_assignment_is_refused(self):
        self.refused(LIB_SH + "LOOP_CRATES=(other)\n", "LOOP_CRATES", "second time")

    def test_an_indexed_assignment_is_refused(self):
        self.refused(LIB_SH + "PRIVILEGED_CRATES[2]=x\n", "PRIVILEGED_CRATES", "other than NAME=")

    def test_a_declared_or_unset_name_is_refused(self):
        self.refused(LIB_SH + "declare -a SYS_CONSUMER_ALLOW\n", "SYS_CONSUMER_ALLOW")
        self.refused(LIB_SH + "unset TRUSTED_ROOTS\n", "TRUSTED_ROOTS")

    def test_a_missing_list_is_refused(self):
        self.refused(LIB_SH.replace("LOOP_CRATES=(loop)\n", ""), "LOOP_CRATES", "not assigned")

    def test_an_unparsed_token_is_refused(self):
        self.refused(LIB_SH.replace("LOOP_CRATES=(loop)", "LOOP_CRATES=(loop $(ls))"), "LOOP_CRATES")
        self.refused(LIB_SH.replace("LOOP_CRATES=(loop)", "LOOP_CRATES=(loop $X)"), "does not parse: $X")
        self.refused(LIB_SH.replace("LOOP_CRATES=(loop)", "LOOP_CRATES=(Bad_Name)"), "does not parse")
        self.refused(LIB_SH.replace("LOOP_CRATES=(loop)", "LOOP_CRATES=(\"${OTHER[@]}\")"),
                     "does not read")

    def test_reads_and_comments_are_not_writes(self):
        src = LIB_SH + "# UNTRUSTED_BINS+=(x) in a comment\nfor b in \"${UNTRUSTED_BINS[@]}\"; do :; done\n"
        self.assertEqual(generate.tcb_lists(src)["untrusted"], ["cli"])


def fake_metadata(edges, members):
    """edges: {pkg: [(dep, kind), ...]}; kind None, "build" or "dev"."""
    pkgs = sorted(set(edges) | {d for ds in edges.values() for d, _ in ds})
    return json.dumps({
        "packages": [{"id": f"id-{p}", "name": p} for p in pkgs],
        "workspace_members": [f"id-{m}" for m in members],
        "resolve": {"nodes": [{"id": f"id-{p}", "deps": [
            {"pkg": f"id-{d}", "dep_kinds": [{"kind": k}]} for d, k in edges.get(p, [])]}
            for p in pkgs]},
    })


class DepClosure(unittest.TestCase):
    T = generate.SUPPORTED_TARGETS
    BASE = {"bin": [("lib", None), ("bld", "build"), ("tst", "dev")],
            "lib": [("deep", None)], "bld": [("bdeep", None)], "tst": []}

    def run_with(self, per_target):
        calls = []

        def fake_sh(*args):
            calls.append(args)
            t = args[args.index("--filter-platform") + 1]
            v = per_target[t]
            if isinstance(v, Exception):
                raise v
            return v

        orig = generate.sh
        generate.sh = fake_sh
        try:
            return generate.dep_closure(["bin"]), calls
        finally:
            generate.sh = orig

    def test_normal_edges_only_and_transitive(self):
        meta = fake_metadata(self.BASE, ["bin", "lib"])
        out, _ = self.run_with({t: meta for t in self.T})
        for t in self.T:
            closure, direct = out[t]["bin"]
            self.assertEqual(closure, {"bin", "lib", "deep"})
            self.assertEqual(direct, {"lib"})

    def test_each_supported_target_is_read_on_its_own(self):
        linux = dict(self.BASE, bin=self.BASE["bin"] + [("only-linux", None)])
        metas = {self.T[0]: fake_metadata(self.BASE, ["bin"])}
        metas.update({t: fake_metadata(linux, ["bin"]) for t in self.T[1:]})
        out, calls = self.run_with(metas)
        self.assertEqual([c[c.index("--filter-platform") + 1] for c in calls], list(self.T))
        self.assertNotIn("only-linux", out[self.T[0]]["bin"][0])
        for t in self.T[1:]:
            self.assertIn("only-linux", out[t]["bin"][0])

    def test_a_failed_metadata_read_exits(self):
        meta = fake_metadata(self.BASE, ["bin"])
        for bad in self.T:
            per = {t: meta for t in self.T}
            per[bad] = subprocess.CalledProcessError(101, ["cargo"])
            with self.assertRaises(SystemExit) as cm:
                self.run_with(per)
            self.assertIn(bad, str(cm.exception))

    def test_a_bin_that_is_not_a_member_exits(self):
        meta = fake_metadata(self.BASE, ["lib"])
        with self.assertRaises(SystemExit):
            self.run_with({t: meta for t in self.T})


if __name__ == "__main__":
    unittest.main()
