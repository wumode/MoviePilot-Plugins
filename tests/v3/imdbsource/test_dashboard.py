import pytest

from app.plugins.imdbsource import ImdbSource
from app.plugins.imdbsource.schema import StaffPickApiResponse


def _build_dashboard_plugin(
    *,
    staff_picks: bool = True,
    component_size: str = "medium",
    interval: int = 10,
    cache: StaffPickApiResponse | None = None,
) -> ImdbSource:
    """构造仅用于验证首页小组件渲染结构的 ImdbSource 实例。"""
    plugin = object.__new__(ImdbSource)
    plugin._staff_picks = staff_picks
    plugin._component_size = component_size
    plugin._interval = interval
    plugin._staff_picks_cache = cache
    return plugin


def _build_sample_cache(*, with_ranking: bool = True, with_cast: bool = True) -> StaffPickApiResponse:
    """构造包含完整或部分可选字段的编辑精选缓存。"""
    title = {
        "id": "tt0111161",
        "titleText": {"text": "The Shawshank Redemption"},
        "titleType": {"id": "movie"},
        "releaseYear": {"year": 1994},
        "plot": {"plotText": {"plainText": "A banker convicted of uxoricide forms a friendship over a quarter century."}},
        "primaryImage": {"id": "rm_poster", "url": "https://m.media-amazon.com/images/poster.jpg"},
        "ratingsSummary": {"aggregateRating": 9.3, "voteCount": 2900000},
        "certificate": {"rating": "R"},
    }
    if with_ranking:
        title["meterRanking"] = {"currentRank": 12, "meterType": "TITLE_METER"}

    names = (
        [
            {
                "id": "nm0000209",
                "nameText": {"text": "Tim Robbins"},
                "primaryImage": {"id": "rm_name", "url": "https://m.media-amazon.com/images/tim.jpg"},
            }
        ]
        if with_cast
        else []
    )

    return StaffPickApiResponse.model_validate(
        {
            "updated_at": "2026-12-20T00:00:00Z",
            "entries": [
                {
                    "name": "The Shawshank Redemption",
                    "id": "tt0111161",
                    "rmconst": "rm_backdrop",
                    "detail": "编辑年度推荐",
                    "description": "Two imprisoned men bond over a number of years.",
                    "relatedConst": ["nm0000209", "nm0000209"] if with_cast else [],
                }
            ],
            "imdb_items": {
                "titles": [title],
                "names": names,
                "videos": [],
                "images": [
                    {"id": "rm_backdrop", "url": "https://m.media-amazon.com/images/backdrop.jpg"},
                ],
            },
        }
    )


def _walk_components(node):
    """递归遍历 Dashboard JSON 组件树。"""
    if isinstance(node, list):
        for item in node:
            yield from _walk_components(item)
        return
    if isinstance(node, dict):
        yield node
        for child in node.get("content") or []:
            yield from _walk_components(child)


def test_dashboard_disabled_returns_none() -> None:
    """未开启编辑精选组件时应返回 None。"""
    plugin = _build_dashboard_plugin(staff_picks=False)
    assert plugin.get_dashboard() is None


def test_dashboard_empty_state_uses_scoped_styles() -> None:
    """无缓存数据时应返回带作用域样式的空状态组件。"""
    plugin = _build_dashboard_plugin(cache=None)
    cols, attrs, elements = plugin.get_dashboard()

    assert cols == {"cols": 12, "md": 8}
    assert attrs == {"border": False}
    assert elements[0]["component"] == "style"
    css = elements[0]["text"]
    assert ".imdb-picks-widget" in css
    assert "\n.hover-card" not in css
    assert "\n.hover-poster" not in css

    nodes = list(_walk_components(elements))
    assert any(n.get("text") == "暂无 IMDb 编辑精选" for n in nodes)


def test_dashboard_renders_hero_and_detail_slides() -> None:
    """有缓存数据时应为每个条目生成大图页和详情页两张轮播图。"""
    plugin = _build_dashboard_plugin(cache=_build_sample_cache(with_ranking=True, with_cast=True))
    cols, attrs, elements = plugin.get_dashboard(user_agent="Mozilla/5.0 X11")

    assert cols == {"cols": 12, "md": 8}
    assert attrs == {"border": False}
    carousel = next(n for n in _walk_components(elements) if n.get("component") == "VCarousel")
    assert carousel["props"]["height"] == 340
    assert carousel["props"]["hide-delimiters"] is False
    assert len(carousel["content"]) == 2

    nodes = list(_walk_components(carousel))
    assert any(n.get("props", {}).get("class") == "imdb-hero-scrim" for n in nodes)
    assert any(n.get("props", {}).get("class") == "imdb-detail-scrim" for n in nodes)
    assert any(n.get("text") == "#12 TITLEMeter" for n in nodes)
    assert any(n.get("props", {}).get("class") == "imdb-cast-strip mt-3" for n in nodes)
    cast_links = [
        n for n in nodes
        if n.get("component") == "a" and "imdb-cast-item" in n.get("props", {}).get("class", "")
    ]
    assert len(cast_links) == 1
    assert any(
        n.get("component") == "a"
        and n.get("props", {}).get("href", "").startswith("#/media?media_source=imdb&media_id=tt0111161")
        for n in nodes
    )


def test_dashboard_omits_blank_meter_ranking_chip() -> None:
    """当条目缺少热度排名时，不应渲染空白排名 Chip。"""
    plugin = _build_dashboard_plugin(cache=_build_sample_cache(with_ranking=False, with_cast=False))
    _, _, elements = plugin.get_dashboard()

    chips = [n for n in _walk_components(elements) if n.get("component") == "VChip"]
    assert all(chip.get("text") for chip in chips)
    assert not any("imdb-rank-chip" in chip.get("props", {}).get("class", "") for chip in chips)
    assert not any(n.get("props", {}).get("class") == "imdb-cast-strip mt-3" for n in _walk_components(elements))


@pytest.mark.parametrize(
    ("size", "expected_md", "user_agent", "expected_height", "expect_cast"),
    (
        ("small", 4, "Mozilla/5.0 X11", 340, False),
        ("medium-small", 6, "Mozilla/5.0 X11", 340, True),
        ("medium", 8, "Mozilla/5.0 iPhone Mobile", 540, True),
    ),
)
def test_dashboard_responsive_sizes(
    size: str,
    expected_md: int,
    user_agent: str,
    expected_height: int,
    expect_cast: bool,
) -> None:
    """不同组件规格与移动端 UA 应返回匹配的栅格列宽、高度与演员条策略。"""
    plugin = _build_dashboard_plugin(
        component_size=size,
        cache=_build_sample_cache(with_ranking=True, with_cast=True),
    )
    cols, _, elements = plugin.get_dashboard(user_agent=user_agent)

    assert cols == {"cols": 12, "md": expected_md}
    carousel = next(n for n in _walk_components(elements) if n.get("component") == "VCarousel")
    assert carousel["props"]["height"] == expected_height
    has_cast = any(n.get("props", {}).get("class") == "imdb-cast-strip mt-3" for n in _walk_components(elements))
    assert has_cast is expect_cast
