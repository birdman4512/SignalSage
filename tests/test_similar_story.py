"""Near-duplicate rules: merge syndicated copies, keep distinct stories and follow-ups apart."""

from signalsage.digest.ranking import similar_story


def _story(title: str, slug: str, summary: str = "") -> dict:
    return {"title": title, "link": f"https://x.test/{slug}", "summary": summary}


def test_same_cve_same_news_merges():
    assert similar_story(
        _story("CVE-2026-1234 Foo flaw", "a"), _story("Foo bug CVE-2026-1234 details", "b")
    )


def test_different_cves_never_merge_even_with_identical_vectors():
    vec = [1.0, 0.0, 0.0]
    assert not similar_story(
        _story("Chrome fixes CVE-2026-1111", "a"),
        _story("Chrome fixes CVE-2026-2222", "b"),
        vec,
        vec,
    )


def test_follow_up_with_new_development_stays_separate():
    assert not similar_story(
        _story("CVE-2026-1234 disclosed in Foo", "a"),
        _story("CVE-2026-1234 now actively exploited in Foo", "b"),
    )
    assert not similar_story(
        _story("CVE-2026-9999 patched", "a"),
        _story("CVE-2026-9999 exploited in the wild", "b"),
    )


def test_embedding_match_without_shared_headline_does_not_merge():
    vec = [1.0, 0.0, 0.0]
    assert not similar_story(
        _story("Hospital network hit by hackers", "a"),
        _story("Woolworths confirms customer data breach", "b"),
        vec,
        vec,
    )


def test_embedding_match_with_shared_headline_merges():
    vec = [1.0, 0.0, 0.0]
    assert similar_story(
        _story("Clayton council confirms cyber attack on systems", "a"),
        _story("Cyber attack hits Clayton council systems", "b"),
        vec,
        vec,
    )


def test_contains_any_matches_like_contains():
    from signalsage.digest.ranking import contains, contains_any

    terms = ["exploit", "zero-day", "apt", "llm", "零日", "out-of-band"]
    for text in [
        "Hackers exploited a flaw",
        "An adaptation of the plan",
        "New LLMs released",
        "零日漏洞 found",
        "Microsoft ships out-of-band patch",
        "A zero-days market",
        "Nothing relevant here",
    ]:
        assert contains_any(text, terms) == any(contains(text, t) for t in terms), text
    assert not contains_any("anything", [])
    assert not contains_any("anything", ["", "  "])


def test_contains_substring_check_agrees_with_the_pattern():
    """The substring pre-check may only skip phrases the pattern can't match."""
    from signalsage.digest.ranking import _phrases_pattern, contains

    terms = ["Exploit", "zero-day", "APT", "llm", "零日", "out of band", "Straße", "c++"]
    for text in [
        "HACKERS EXPLOITED A FLAW",
        "An adaptation of the plan",
        "New LLMs released",
        "零日漏洞 found",
        "Microsoft ships OUT OF BAND patch",
        "A Zero-Days market",
        "Die STRASSE ist gesperrt",
        "Die Straße ist gesperrt",
        "C++ compilers",
    ]:
        for term in terms:
            pattern = _phrases_pattern((term,))
            assert pattern is not None
            assert contains(text, term) == bool(pattern.search(text)), (text, term)
            assert contains(text, term, text.casefold()) == contains(text, term)
