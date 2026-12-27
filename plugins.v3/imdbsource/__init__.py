import inspect
import re
import urllib.parse
from datetime import datetime
from typing import Any, Callable, Coroutine, Dict, Optional, List, Tuple
from urllib.parse import quote

from apscheduler.triggers.cron import CronTrigger
from fastapi import Query

from app import schemas
from app.sdk.config import settings
from app.sdk.media import MediaInfo, MetaBase
from app.sdk.events import eventmanager, Event
from app.plugins import _PluginBase
from app.schemas import (
    DiscoverSourceEventData,
    MediaRecognizeConvertEventData,
    RecommendSourceEventData,
)
from app.schemas.types import ChainEventType, MediaSource, MediaType, EventType
from app.scheduler import Scheduler

from .imdbhelper import ImdbHelper
from .officialapi import INTERESTS_ID
from .schema import (
    StaffPickEntry,
    ImdbTitle,
    StaffPickApiResponse,
    ImdbMediaInfo,
    SearchParams,
)


class ImdbSource(_PluginBase):
    # 插件名称
    plugin_name = "IMDb源"
    # 插件描述
    plugin_desc = "让探索，推荐和媒体识别支持IMDb数据源。"
    # 插件图标
    plugin_icon = "IMDb_IOS-OSX_App.png"
    # 插件版本
    plugin_version = "2.1.6"
    # 插件作者
    plugin_author = "wumode"
    # 作者主页
    author_url = "https://github.com/wumode"
    # 插件配置项ID前缀
    plugin_config_prefix = "imdbsource_"
    # 加载顺序
    plugin_order = 22
    # 可使用的用户级别
    auth_level = 1

    # 插件配置
    _enabled: bool = False
    _proxy: bool = False
    _staff_picks: bool = False
    _recognize_media: bool = False
    _interests: List[str] = []
    _component_size: str = "medium"
    _chinese_component: bool = False
    _interval: int = 10
    _add_tmdbid: bool = False

    # 私有属性
    _imdb_helper: ImdbHelper = None
    _img_proxy_prefix: str = "/api/v1/system/cache/image?url="
    _staff_picks_cache: StaffPickApiResponse | None = None

    def init_plugin(self, config: dict = None):

        if config:
            self._enabled = bool(config.get("enabled"))
            self._proxy = bool(config.get("proxy"))
            self._staff_picks = bool(config.get("staff_picks"))
            self._recognize_media = bool(config.get("recognize_media"))
            self._chinese_component = bool(config.get("chinese_component"))
            self._add_tmdbid = bool(config.get("add_tmdbid"))
            self._interval = int(config.get("interval") or 10)
            if "interests" not in config:
                self._interests = ["Anime", "Documentary", "Sitcom"]
            else:
                self._interests = config["interests"]
                if isinstance(self._interests, str):
                    self._interests = [self._interests]
            self._component_size = config.get("component_size") or "medium"
            self._update_config()

        self._imdb_helper = ImdbHelper(proxies=settings.PROXY if self._proxy else None)
        if "media-amazon.com" not in settings.SECURITY_IMAGE_DOMAINS:
            settings.SECURITY_IMAGE_DOMAINS.append("media-amazon.com")
        if "media-imdb.com" not in settings.SECURITY_IMAGE_DOMAINS:
            settings.SECURITY_IMAGE_DOMAINS.append("media-imdb.com")
        else:
            self.stop_service()

    def get_service(self) -> List[Dict[str, Any]]:
        if self.get_state() and self._staff_picks:
            return [
                {
                    "id": "ImdbSource",
                    "name": "刷新主屏幕组件",
                    "trigger": CronTrigger.from_crontab("0 */6 * * *"),
                    "func": self.async_fetch_staff_picks,
                    "kwargs": {},
                },
                {
                    "id": "ImdbSource.StaffPicks.Now",
                    "name": "刷新主屏幕组件",
                    "trigger": "date",
                    "func": self.async_fetch_staff_picks,
                    "kwargs": {},
                },
            ]
        return []

    def get_state(self) -> bool:
        return self._enabled

    def get_dashboard_meta(self) -> Optional[List[Dict[str, str]]]:
        if not self._staff_picks:
            return []
        return [
            {"key": "Staff Picks", "name": "IMDb 编辑精选"},
        ]

    def get_dashboard(
        self, **kwargs
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any], List[dict]]]:
        """
        获取插件仪表盘页面，需要返回：1、仪表板col配置字典；2、全局配置（自动刷新等）；3、仪表板页面元素配置json（含数据）
        1、col配置参考：
        {
            "cols": 12, "md": 6
        }
        2、全局配置参考：
        {
            "refresh": 10 // 自动刷新时间，单位秒
        }
        3、页面配置使用Vuetify组件拼装，参考：https://vuetifyjs.com/
        """
        if not self._staff_picks:
            return None

        def year_and_type(title: ImdbTitle) -> Tuple[MediaType, str | None]:
            media_id = title.title_type.id
            release_year = (
                f"{title.release_year.year}"
                if title.release_year
                else datetime.now().date().strftime("%Y")
            )
            media_type = ImdbHelper.type_to_mtype(media_id.value)
            return media_type, release_year

        def parse_rating_parts(title: ImdbTitle) -> Tuple[str, str]:
            """拆分 IMDb 评分数值与投票数，便于独立排版。"""
            if title.ratings_summary and title.ratings_summary.aggregate_rating:
                score = f"{title.ratings_summary.aggregate_rating:.1f}"
                votes = ""
                if title.ratings_summary.vote_count:
                    # 复用 schema 的 rating_text 提取括号内的投票数
                    full = title.rating_text
                    if "(" in full and ")" in full:
                        votes = full[full.index("(") : full.index(")") + 1]
                return score, votes
            return "", ""

        def proxied_image(url: str | None) -> str:
            return f"{self._img_proxy_prefix}{quote(url or '')}" if url else ""

        # 列配置
        size_config = {
            "small": {"cols": {"cols": 12, "md": 4}},
            "medium-small": {"cols": {"cols": 12, "md": 6}},
            "medium": {"cols": {"cols": 12, "md": 8}},
        }

        component_size = self._component_size or "medium"
        config = size_config.get(component_size, size_config["medium"])
        is_compact = component_size == "small"

        cols: dict[str, int] = config["cols"]
        height = 340
        is_mobile = ImdbSource.is_mobile(kwargs.get("user_agent"))
        if is_mobile:
            height = 540
        # 全局配置：宿主在 border=False 时已提供外层 VCard 与 p-0 内容区
        attrs = {"border": False}

        style = {
            "component": "style",
            "text": """
.imdb-picks-widget {
  position: relative;
  overflow: hidden;
  border-radius: inherit;
  background: #0e1118;
}
.imdb-picks-widget .v-carousel__controls {
  height: 26px;
  background: transparent;
  padding: 0 16px 6px;
  overflow: hidden;
  flex-wrap: nowrap;
}
.imdb-picks-widget .v-carousel__controls__item {
  margin: 0 2px !important;
  width: 6px !important;
  height: 6px !important;
  min-width: 6px !important;
  border-radius: 999px !important;
  opacity: 0.4;
  background: rgba(255, 255, 255, 0.72) !important;
  transition: width 0.25s ease, opacity 0.25s ease, background-color 0.25s ease;
}
.imdb-picks-widget .v-carousel__controls__item .v-btn__content,
.imdb-picks-widget .v-carousel__controls__item .v-icon {
  display: none !important;
}
.imdb-picks-widget .v-carousel__controls__item.v-btn--active {
  width: 18px !important;
  opacity: 1;
  background: #f5c518 !important;
}
.imdb-picks-widget .v-window__left,
.imdb-picks-widget .v-window__right {
  width: 32px !important;
  height: 32px !important;
  background: rgba(14, 17, 24, 0.62) !important;
  border: 1px solid rgba(255, 255, 255, 0.16) !important;
  color: rgba(255, 255, 255, 0.92) !important;
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
  transition: background-color 0.2s ease, border-color 0.2s ease, transform 0.2s ease;
}
.imdb-picks-widget .v-window__left {
  margin-left: 8px !important;
}
.imdb-picks-widget .v-window__right {
  margin-right: 8px !important;
}
.imdb-picks-widget .v-window__left:hover,
.imdb-picks-widget .v-window__right:hover {
  background: rgba(245, 197, 24, 0.24) !important;
  border-color: rgba(245, 197, 24, 0.65) !important;
  color: #f5c518 !important;
  transform: scale(1.06);
}
.imdb-picks-widget .imdb-hero-scrim {
  position: absolute;
  inset: 0;
  z-index: 1;
  background: linear-gradient(
    180deg,
    rgba(10, 12, 18, 0.45) 0%,
    rgba(10, 12, 18, 0.08) 34%,
    rgba(10, 12, 18, 0.68) 68%,
    rgba(10, 12, 18, 0.94) 100%
  );
  pointer-events: none;
}
.imdb-picks-widget .imdb-detail-scrim {
  position: absolute;
  inset: 0;
  z-index: 1;
  background: linear-gradient(
    135deg,
    rgba(11, 14, 22, 0.88) 0%,
    rgba(15, 19, 30, 0.74) 52%,
    rgba(11, 14, 22, 0.92) 100%
  );
  backdrop-filter: blur(12px) saturate(1.25);
  -webkit-backdrop-filter: blur(12px) saturate(1.25);
  pointer-events: none;
}
.imdb-picks-widget .imdb-brand-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  background: rgba(14, 17, 24, 0.56);
  border: 1px solid rgba(255, 255, 255, 0.16);
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
  color: rgba(255, 255, 255, 0.92);
  font-size: 0.75rem;
  font-weight: 600;
  letter-spacing: 0.02em;
}
.imdb-picks-widget .imdb-brand-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #f5c518;
  box-shadow: 0 0 8px rgba(245, 197, 24, 0.75);
  flex-shrink: 0;
}
.imdb-picks-widget .imdb-score-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 9px;
  border-radius: 999px;
  background: rgba(245, 197, 24, 0.16);
  border: 1px solid rgba(245, 197, 24, 0.38);
  color: #f5c518;
  font-size: 0.78rem;
  font-weight: 700;
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
}
.imdb-picks-widget .imdb-title-link {
  color: #ffffff;
  text-decoration: none;
  transition: color 0.2s ease;
}
.imdb-picks-widget .imdb-title-link:hover {
  color: #f5c518;
}
.imdb-picks-widget .imdb-title-link .imdb-chevron {
  transition: transform 0.2s ease;
}
.imdb-picks-widget .imdb-title-link:hover .imdb-chevron {
  transform: translateX(3px);
}
.imdb-picks-widget .imdb-glass-chip {
  background: rgba(255, 255, 255, 0.12) !important;
  border: 1px solid rgba(255, 255, 255, 0.18) !important;
  color: rgba(255, 255, 255, 0.9) !important;
  backdrop-filter: blur(6px);
  -webkit-backdrop-filter: blur(6px);
}
.imdb-picks-widget .imdb-rank-chip {
  background: rgba(245, 197, 24, 0.16) !important;
  border: 1px solid rgba(245, 197, 24, 0.42) !important;
  color: #f5c518 !important;
  font-weight: 600;
}
.imdb-picks-widget .imdb-hover-poster {
  border-radius: 10px;
  border: 1px solid rgba(255, 255, 255, 0.18);
  background: rgba(255, 255, 255, 0.05);
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.48), 0 2px 6px rgba(0, 0, 0, 0.3);
  transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1),
              box-shadow 0.28s cubic-bezier(0.22, 1, 0.36, 1),
              border-color 0.28s ease;
  backface-visibility: hidden;
  overflow: hidden;
}
.imdb-picks-widget .imdb-hover-poster:hover {
  transform: translateY(-4px) scale(1.02);
  border-color: rgba(245, 197, 24, 0.6);
  box-shadow: 0 20px 36px rgba(0, 0, 0, 0.56),
              0 0 0 1px rgba(245, 197, 24, 0.25);
  cursor: pointer;
}
.imdb-picks-widget .imdb-cast-strip {
  display: flex;
  flex-direction: row;
  align-items: flex-start;
  gap: 12px;
  overflow: hidden;
  max-width: 100%;
  -webkit-mask-image: linear-gradient(to right, #000 88%, transparent 100%);
  mask-image: linear-gradient(to right, #000 88%, transparent 100%);
}
.imdb-picks-widget .imdb-cast-avatar {
  border: 2px solid rgba(255, 255, 255, 0.22);
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.35);
  transition: border-color 0.22s ease, transform 0.22s ease;
  box-sizing: border-box;
  flex-shrink: 0;
}
.imdb-picks-widget .imdb-cast-item:hover .imdb-cast-avatar {
  border-color: #f5c518;
  transform: translateY(-2px);
}
.imdb-picks-widget .imdb-empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-height: 220px;
  padding: 32px 20px;
  background: radial-gradient(circle at 50% 0%, rgba(245, 197, 24, 0.12), transparent 62%), #0e1118;
  color: rgba(255, 255, 255, 0.88);
  text-align: center;
}
.imdb-picks-widget .imdb-empty-icon {
  width: 52px;
  height: 52px;
  border-radius: 14px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: rgba(245, 197, 24, 0.14);
  border: 1px solid rgba(245, 197, 24, 0.3);
}
""",
        }

        # 获取编辑精选缓存数据
        staff_picks = self._staff_picks_cache
        if not staff_picks:
            elements = [
                style,
                {
                    "component": "div",
                    "props": {"class": "imdb-picks-widget"},
                    "content": [
                        {
                            "component": "div",
                            "props": {"class": "imdb-empty-state"},
                            "content": [
                                {
                                    "component": "div",
                                    "props": {"class": "imdb-empty-icon"},
                                    "content": [
                                        {
                                            "component": "VIcon",
                                            "props": {"color": "#f5c518", "size": 26},
                                            "text": "mdi-movie-open-outline",
                                        }
                                    ],
                                },
                                {
                                    "component": "div",
                                    "props": {
                                        "class": "text-subtitle-1 font-weight-bold",
                                        "style": "color: rgba(255, 255, 255, 0.92);",
                                    },
                                    "text": "暂无 IMDb 编辑精选",
                                },
                                {
                                    "component": "div",
                                    "props": {
                                        "class": "text-caption",
                                        "style": "color: rgba(255, 255, 255, 0.56);",
                                    },
                                    "text": "将在后台定时任务刷新后自动展示",
                                },
                            ],
                        }
                    ],
                },
            ]
            return cols, attrs, elements

        entries = staff_picks.entries
        imdb_items = staff_picks.imdb_items
        images = imdb_items.images
        names = imdb_items.names
        titles = imdb_items.titles
        contents = []
        title_font_size = (
            "clamp(1.1rem, 2vw, 1.35rem)"
            if is_compact
            else "clamp(1.25rem, 2.3vw, 1.65rem)"
        )

        for entry in entries:
            imdb_title = next((t for t in titles if t.id == entry.ttconst), None)
            if not imdb_title:
                continue
            # 按演员 ID 去重，避免 relatedconst 重复导致头像重复显示
            seen_cast_ids = set()
            cast = []
            for related in entry.relatedconst:
                if related in seen_cast_ids:
                    continue
                matched = next((name for name in names if name.id == related), None)
                if matched:
                    seen_cast_ids.add(related)
                    cast.append(matched)
            mtype, year = year_and_type(imdb_title)
            score_text, votes_text = parse_rating_parts(imdb_title)
            mp_url = (
                f"/media?media_source={MediaSource.IMDb.value}"
                f"&media_id={entry.ttconst}&title={entry.name}"
                f"&year={year}&type={mtype.value}"
            )
            primary_img_raw = next(
                (f"{image.url}" for image in images if image.id == entry.rmconst), ""
            )
            primary_img_url = proxied_image(primary_img_raw)

            # 顶部角标：品牌标识 + 评分胶囊
            top_bar_items: List[dict[str, Any]] = [
                {
                    "component": "div",
                    "props": {"class": "imdb-brand-pill"},
                    "content": [
                        {"component": "span", "props": {"class": "imdb-brand-dot"}},
                        {"component": "span", "text": "IMDb 编辑精选"},
                    ],
                }
            ]
            if score_text:
                top_bar_items.append(
                    {
                        "component": "div",
                        "props": {"class": "imdb-score-pill"},
                        "content": [
                            {
                                "component": "VIcon",
                                "props": {"size": 14, "color": "#f5c518"},
                                "text": "mdi-star",
                            },
                            {"component": "span", "text": score_text},
                        ],
                    }
                )

            hero_meta_items: List[str] = [imdb_title.title_type.text]
            if year:
                hero_meta_items.append(year)
            if imdb_title.certificate_text:
                hero_meta_items.append(imdb_title.certificate_text)

            # 轮播页 1：电影感大图展示
            item1 = {
                "component": "VCarouselItem",
                "props": {
                    "src": primary_img_url,
                    "cover": True,
                    "position": "top",
                },
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "imdb-hero-scrim"},
                    },
                    {
                        "component": "div",
                        "props": {
                            "class": "d-flex align-center justify-space-between w-100",
                            "style": "position: absolute; top: 0; left: 0; right: 0; z-index: 2; padding: 14px 16px;",
                        },
                        "content": top_bar_items,
                    },
                    {
                        "component": "div",
                        "props": {
                            "class": "w-100 d-flex flex-column justify-end text-white",
                            "style": "position: absolute; left: 0; right: 0; bottom: 0; z-index: 2; padding: 18px 20px 34px;",
                        },
                        "content": [
                            {
                                "component": "div",
                                "props": {
                                    "class": "text-caption font-weight-medium mb-1",
                                    "style": "color: rgba(255, 255, 255, 0.72); letter-spacing: 0.04em;",
                                },
                                "text": " · ".join(hero_meta_items),
                            },
                            {
                                "component": "a",
                                "props": {
                                    "href": f"#{mp_url}",
                                    "rel": "noopener noreferrer",
                                    "class": "imdb-title-link d-inline-flex align-center mb-1",
                                    "style": f"font-size: {title_font_size}; font-weight: 800; line-height: 1.25; max-width: 100%;",
                                },
                                "content": [
                                    {
                                        "component": "span",
                                        "props": {"class": "text-truncate"},
                                        "html": f"{entry.name}",
                                    },
                                    {
                                        "component": "VIcon",
                                        "props": {
                                            "class": "imdb-chevron ml-1 flex-shrink-0",
                                            "size": 20,
                                        },
                                        "text": "mdi-chevron-right",
                                    },
                                ],
                            },
                            {
                                "component": "div",
                                "props": {
                                    "class": "line-clamp-2 overflow-hidden",
                                    "style": "font-size: 0.85rem; line-height: 1.5; color: rgba(255, 255, 255, 0.8); max-width: 92%;",
                                },
                                "html": imdb_title.plot_text,
                            },
                        ],
                    },
                ],
            }

            cast_size = 42 if is_mobile else 48
            cast_ui = {
                "component": "div",
                "props": {
                    "class": "imdb-cast-strip mt-3",
                },
                "content": [
                    {
                        "component": "a",
                        "props": {
                            "href": f"https://www.imdb.com/name/{cs.id}",
                            "target": "_blank",
                            "rel": "noopener noreferrer",
                            "class": "imdb-cast-item d-flex flex-column align-center text-decoration-none flex-shrink-0",
                            "style": "width: 70px;",
                        },
                        "content": [
                            {
                                "component": "VAvatar",
                                "props": {
                                    "size": cast_size,
                                    "class": "imdb-cast-avatar mb-1",
                                },
                                "content": [
                                    {
                                        "component": "VImg",
                                        "props": {
                                            "src": proxied_image(
                                                cs.primary_image.url
                                                if cs.primary_image
                                                else ""
                                            ),
                                            "alt": cs.name_text.text,
                                            "cover": True,
                                        },
                                    }
                                ],
                            },
                            {
                                "component": "span",
                                "props": {
                                    "class": "text-caption text-center d-inline-block text-truncate w-100",
                                    "style": "font-size: 0.7rem !important; color: rgba(255, 255, 255, 0.76); line-height: 1.25;",
                                },
                                "html": cs.name_text.text,
                            },
                        ],
                    }
                    for cs in cast
                ],
            }

            poster_raw = next(
                (
                    f"{title.primary_image.url if title.primary_image else ''}"
                    for title in titles
                    if title.id == entry.ttconst
                ),
                None,
            )
            poster_url = proxied_image(poster_raw)
            meter_ranking_url = (
                imdb_title.meter_ranking.url if imdb_title.meter_ranking else None
            )
            poster_max_w = "132" if (is_mobile or is_compact) else "156"
            poster_max_h = "198" if (is_mobile or is_compact) else "234"
            poster_com = {
                "component": "VImg",
                "props": {
                    "src": poster_url,
                    "alt": f"{entry.name} 海报",
                    "cover": True,
                    "class": "imdb-hover-poster",
                    "max-width": poster_max_w,
                    "max-height": poster_max_h,
                    "style": "width: 100%; height: auto; aspect-ratio: 2/3;",
                },
            }

            poster_ui = {
                "component": "a",
                "props": {
                    "href": f"https://www.imdb.com/title/{entry.ttconst}",
                    "target": "_blank",
                    "rel": "noopener noreferrer",
                    "class": "text-decoration-none d-flex justify-center w-100",
                },
                "content": [poster_com],
            }

            # 仅在存在热度排名时渲染排名徽章，避免出现空白 Chip
            meta_chips: List[dict[str, Any]] = []
            if imdb_title.meter_ranking_text:
                rank_props: dict[str, Any] = {
                    "append-icon": "mdi-trending-up",
                    "size": "x-small" if is_compact else "small",
                    "class": "imdb-rank-chip",
                }
                if meter_ranking_url:
                    rank_props["href"] = meter_ranking_url
                    rank_props["target"] = "_blank"
                    rank_props["rel"] = "noopener noreferrer"
                meta_chips.append(
                    {
                        "component": "VChip",
                        "props": rank_props,
                        "text": imdb_title.meter_ranking_text,
                    }
                )
            meta_chips.append(
                {
                    "component": "VChip",
                    "props": {
                        "size": "x-small" if is_compact else "small",
                        "class": "imdb-glass-chip",
                    },
                    "text": imdb_title.title_type.text,
                }
            )
            if year:
                meta_chips.append(
                    {
                        "component": "VChip",
                        "props": {
                            "size": "x-small" if is_compact else "small",
                            "class": "imdb-glass-chip",
                        },
                        "text": year,
                    }
                )
            if imdb_title.certificate_text:
                meta_chips.append(
                    {
                        "component": "VChip",
                        "props": {
                            "size": "x-small" if is_compact else "small",
                            "class": "imdb-glass-chip",
                        },
                        "text": imdb_title.certificate_text,
                    }
                )

            rating_children: List[dict[str, Any]] = [
                {
                    "component": "div",
                    "props": {"class": "imdb-score-pill"},
                    "content": [
                        {
                            "component": "VIcon",
                            "props": {"color": "#f5c518", "size": 15},
                            "text": "mdi-star",
                        },
                        {
                            "component": "span",
                            "text": score_text or "-/10",
                        },
                    ],
                }
            ]
            if votes_text:
                rating_children.append(
                    {
                        "component": "span",
                        "props": {
                            "class": "text-caption",
                            "style": "color: rgba(255, 255, 255, 0.62);",
                        },
                        "text": votes_text,
                    }
                )
            if entry.detail:
                rating_children.append(
                    {
                        "component": "span",
                        "props": {
                            "class": "text-caption font-weight-bold text-truncate",
                            "style": "color: #f5c518; letter-spacing: 0.01em;",
                        },
                        "text": entry.detail,
                    }
                )

            rating_ui = {
                "component": "div",
                "props": {
                    "class": "d-flex align-center flex-wrap mb-2",
                    "style": "gap: 8px;",
                },
                "content": rating_children,
            }

            desc_lines = "line-clamp-2" if (is_mobile or is_compact) else "line-clamp-3"
            title_ui: dict[str, Any] = {
                "component": "div",
                "props": {
                    "class": "d-flex flex-column justify-center w-100",
                    "style": "max-width: 100%; overflow: hidden;",
                },
                "content": [
                    {
                        "component": "a",
                        "props": {
                            "href": f"#{mp_url}",
                            "rel": "noopener noreferrer",
                            "class": "imdb-title-link d-inline-flex align-center mb-2",
                            "style": f"font-size: {title_font_size}; font-weight: 800; line-height: 1.2; max-width: 100%;",
                        },
                        "content": [
                            {
                                "component": "span",
                                "html": f"{entry.name}",
                                "props": {"class": "text-truncate overflow-hidden"},
                            },
                            {
                                "component": "VIcon",
                                "props": {
                                    "class": "imdb-chevron ml-1 flex-shrink-0",
                                    "size": 20,
                                },
                                "text": "mdi-chevron-right",
                            },
                        ],
                    },
                    {
                        "component": "div",
                        "props": {
                            "class": "d-flex align-center flex-wrap mb-2",
                            "style": "gap: 6px;",
                        },
                        "content": meta_chips,
                    },
                    rating_ui,
                    {
                        "component": "div",
                        "props": {
                            "class": f"text-body-2 {desc_lines} overflow-hidden",
                            "style": "line-height: 1.55; color: rgba(255, 255, 255, 0.78);",
                        },
                        "html": entry.description,
                    },
                ],
            }
            if cast and not is_compact:
                title_ui["content"].append(cast_ui)

            # 轮播页 2：毛玻璃背景海报与详情卡片
            item2_cols: List[dict[str, Any]] = []
            if is_compact:
                item2_cols.append(
                    {
                        "component": "VCol",
                        "props": {
                            "cols": 12,
                            "class": "d-flex pa-3",
                        },
                        "content": [title_ui],
                    }
                )
            else:
                item2_cols.extend(
                    [
                        {
                            "component": "VCol",
                            "props": {
                                "cols": 12,
                                "md": 3,
                                "class": "d-flex justify-center align-center pa-2 pa-md-3",
                            },
                            "content": [poster_ui],
                        },
                        {
                            "component": "VCol",
                            "props": {
                                "cols": 12,
                                "md": 9,
                                "class": "d-flex align-center pa-2 pa-md-3",
                            },
                            "content": [title_ui],
                        },
                    ]
                )

            item2 = {
                "component": "VCarouselItem",
                "props": {
                    "src": primary_img_url,
                    "cover": True,
                    "position": "top",
                },
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "imdb-detail-scrim"},
                    },
                    {
                        "component": "div",
                        "props": {
                            "class": "d-flex align-center w-100 h-100",
                            "style": "position: absolute; inset: 0; z-index: 2; padding: 14px 44px 34px;",
                        },
                        "content": [
                            {
                                "component": "VRow",
                                "props": {
                                    "class": "w-100 ma-0",
                                    "align": "center",
                                },
                                "content": item2_cols,
                            },
                        ],
                    },
                ],
            }

            contents.append(item1)
            contents.append(item2)

        elements = [
            style,
            {
                "component": "div",
                "props": {"class": "imdb-picks-widget"},
                "content": [
                    {
                        "component": "VCarousel",
                        "props": {
                            "continuous": True,
                            "show-arrows": "hover",
                            "hide-delimiters": False,
                            "delimiter-icon": "mdi-circle",
                            "cycle": True,
                            "interval": self._interval * 1000,
                            "height": height,
                        },
                        "content": contents,
                    }
                ],
            },
        ]
        return cols, attrs, elements

    @staticmethod
    def get_command() -> List[Dict[str, Any]]:
        pass

    def get_form(self) -> Tuple[List[dict], Dict[str, Any]]:
        """
        拼装插件配置页面，需要返回两块数据：1、页面配置；2、数据结构
        """
        option_groups = []
        for i, v in INTERESTS_ID.items():
            options = []
            for name, in_id in v.items():
                option = {
                    "component": "VCol",
                    "props": {"cols": 12, "md": 3},
                    "content": [
                        {
                            "component": "VCheckbox",
                            "props": {
                                "label": name,
                                "value": name,
                                "model": "interests",
                            },
                        }
                    ],
                }
                options.append(option)
            group = {
                "component": "VExpansionPanel",
                "content": [
                    {"component": "VExpansionPanelTitle", "text": i},
                    {
                        "component": "VExpansionPanelText",
                        "content": [{"component": "VRow", "content": options}],
                    },
                ],
            }
            option_groups.append(group)
        interests_ui = {
            "component": "VExpansionPanels",
            "props": {"multiple": False, "popout": True},
            "content": [
                {
                    "component": "VExpansionPanel",
                    "content": [
                        {"component": "VExpansionPanelTitle", "text": "推荐"},
                        {
                            "component": "VExpansionPanelText",
                            "content": [
                                {
                                    "component": "VRow",
                                    "content": [
                                        {
                                            "component": "VExpansionPanels",
                                            "props": {"multiple": True, "popout": True},
                                            "content": option_groups,
                                        }
                                    ],
                                }
                            ],
                        },
                    ],
                }
            ],
        }
        return [
            {
                "component": "VForm",
                "content": [
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12, "md": 3},
                                "content": [
                                    {
                                        "component": "VSwitch",
                                        "props": {
                                            "model": "enabled",
                                            "label": "启用插件",
                                        },
                                    }
                                ],
                            },
                            {
                                "component": "VCol",
                                "props": {"cols": 12, "md": 3},
                                "content": [
                                    {
                                        "component": "VSwitch",
                                        "props": {
                                            "model": "proxy",
                                            "label": "使用代理服务器",
                                        },
                                    }
                                ],
                            },
                            {
                                "component": "VCol",
                                "props": {"cols": 12, "md": 3},
                                "content": [
                                    {
                                        "component": "VSwitch",
                                        "props": {
                                            "model": "recognize_media",
                                            "label": "媒体识别",
                                        },
                                    }
                                ],
                            },
                            {
                                "component": "VCol",
                                "props": {"cols": 12, "md": 3},
                                "content": [
                                    {
                                        "component": "VSwitch",
                                        "props": {
                                            "model": "add_tmdbid",
                                            "label": "补充TMDB ID",
                                            "hint": "用于在媒体详情页展示剧集组",
                                        },
                                    }
                                ],
                            },
                        ],
                    },
                    {
                        "component": "VExpansionPanels",
                        "props": {"multiple": False, "popout": True},
                        "content": [
                            {
                                "component": "VExpansionPanel",
                                "content": [
                                    {
                                        "component": "VExpansionPanelTitle",
                                        "text": "主屏幕组件配置",
                                    },
                                    {
                                        "component": "VExpansionPanelText",
                                        "content": [
                                            {
                                                "component": "VRow",
                                                "content": [
                                                    {
                                                        "component": "VCol",
                                                        "props": {"cols": 12, "md": 6},
                                                        "content": [
                                                            {
                                                                "component": "VSwitch",
                                                                "props": {
                                                                    "model": "staff_picks",
                                                                    "label": "IMDb 编辑精选组件",
                                                                },
                                                            }
                                                        ],
                                                    },
                                                    {
                                                        "component": "VCol",
                                                        "props": {"cols": 12, "md": 6},
                                                        "content": [
                                                            {
                                                                "component": "VSwitch",
                                                                "props": {
                                                                    "model": "chinese_component",
                                                                    "label": "显示中文",
                                                                },
                                                            }
                                                        ],
                                                    },
                                                ],
                                            },
                                            {
                                                "component": "VRow",
                                                "content": [
                                                    {
                                                        "component": "VCol",
                                                        "props": {
                                                            "cols": 12,
                                                            "md": 6,
                                                        },
                                                        "content": [
                                                            {
                                                                "component": "VTextField",
                                                                "props": {
                                                                    "model": "interval",
                                                                    "label": "切换间隔",
                                                                    "type": "number",
                                                                    "placeholder": 10,
                                                                    "min": 1,
                                                                    "suffix": "秒",
                                                                    "hint": "切换间隔",
                                                                },
                                                            }
                                                        ],
                                                    },
                                                    {
                                                        "component": "VCol",
                                                        "props": {"cols": 12, "md": 6},
                                                        "content": [
                                                            {
                                                                "component": "VSelect",
                                                                "props": {
                                                                    "model": "component_size",
                                                                    "label": "组件规格",
                                                                    "items": [
                                                                        {
                                                                            "title": "小型",
                                                                            "value": "small",
                                                                        },
                                                                        {
                                                                            "title": "中小型",
                                                                            "value": "medium-small",
                                                                        },
                                                                        {
                                                                            "title": "中型",
                                                                            "value": "medium",
                                                                        },
                                                                    ],
                                                                },
                                                            }
                                                        ],
                                                    },
                                                ],
                                            },
                                        ],
                                    },
                                ],
                            },
                        ],
                    },
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12, "md": 12},
                                "content": [interests_ui],
                            }
                        ],
                    },
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12},
                                "content": [
                                    {
                                        "component": "VAlert",
                                        "props": {
                                            "type": "info",
                                            "variant": "tonal",
                                            "title": "代理设置",
                                            "text": "可能需要通过代理访问的域名：「media-amazon.com」「media-imdb.com」「api.tiffara.com」「imdb.com」",
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12},
                                "content": [
                                    {
                                        "component": "VAlert",
                                        "props": {
                                            "border": "start",
                                            "border-color": "info",
                                            "variant": "tonal",
                                            "title": "About IMDxAPI",
                                        },
                                        "content": [
                                            {
                                                "component": "span",
                                                "text": "This plugin makes partial use of the Free IMDb API (tiffara.com), courtesy of ",
                                            },
                                            {
                                                "component": "a",
                                                "props": {
                                                    "href": "https://t.me/imdbapi",
                                                    "target": "_blank",
                                                },
                                                "content": [
                                                    {
                                                        "component": "u",
                                                        "text": "@reflect pprof",
                                                    }
                                                ],
                                            },
                                            {
                                                "component": "span",
                                                "text": ". Huge thanks for this fantastic API!",
                                            },
                                        ],
                                    }
                                ],
                            }
                        ],
                    },
                ],
            }
        ], {
            "enabled": False,
            "proxy": False,
            "staff_picks": False,
            "recognize_media": False,
            "chinese_component": False,
            "add_tmdbid": False,
            "interests": ["Anime", "Documentary", "Sitcom"],
            "component_size": "medium",
            "recognition_mode": "auxiliary",
            "interval": 10,
        }

    def get_page(self) -> List[dict]:
        pass

    def stop_service(self):
        """
        退出插件
        """
        pass

    def get_module(self) -> Dict[str, Any]:
        """
        获取插件模块声明，用于胁持系统模块实现（方法名：方法实现）
        {
            "id1": self.xxx1,
            "id2": self.xxx2,
        }
        """
        modules = {}
        if self._recognize_media:
            modules["async_recognize_media"] = self.async_recognize_media
            modules["recognize_media"] = self.recognize_media
        return modules

    def _update_config(self):
        self.update_config(
            {
                "enabled": self._enabled,
                "proxy": self._proxy,
                "staff_picks": self._staff_picks,
                "recognize_media": self._recognize_media,
                "interests": self._interests,
                "component_size": self._component_size,
                "chinese_component": self._chinese_component,
                "interval": self._interval,
                "add_tmdbid": self._add_tmdbid,
            }
        )

    @staticmethod
    def is_mobile(user_agent):
        if not user_agent:
            return False
        mobile_keywords = [
            "Mobile",
            "iPhone",
            "Android",
            "Kindle",
            "Opera Mini",
            "Opera Mobi",
        ]
        for keyword in mobile_keywords:
            if re.search(keyword, user_agent, re.IGNORECASE):
                return True
        return False

    async def trending(
        self, interest: str, page: int = 1
    ) -> schemas.Response[List[schemas.MediaInfo]]:
        """返回显式统一响应格式的 IMDb 兴趣趋势数据。"""
        if not self._imdb_helper:
            return schemas.Response(success=True, data=[])
        if interest not in self._imdb_helper.get_interests_id():
            return schemas.Response(success=True, data=[])
        title_types = ("tvSeries", "tvMiniSeries", "tvShort", "tvMovie", "movie")
        first_page = False
        if page == 1:
            first_page = True

        search_params = SearchParams(
            title_types=title_types,
            sort_by="POPULARITY",
            sort_order="ASC",
            interests=(interest,),
        )
        results = await self._imdb_helper.async_advanced_title_search(
            search_params, first_page=first_page
        )
        res: List[schemas.MediaInfo] = []
        for edge in results:
            mediainfo = ImdbHelper.title_to_mediainfo(edge.node.title)
            res.append(mediainfo)
        return schemas.Response(success=True, data=res)

    async def imdb_top_250(
        self, page: int = 1
    ) -> schemas.Response[List[schemas.MediaInfo]]:
        """返回显式统一响应格式的 IMDb Top 250 数据。"""
        if not self._imdb_helper:
            return schemas.Response(success=True, data=[])
        title_types = ("movie",)
        first_page = False
        if page == 1:
            first_page = True
        search_params = SearchParams(
            title_types=title_types,
            sort_by="USER_RATING",
            sort_order="DESC",
            ranked=("TOP_RATED_MOVIES-250",),
        )
        results = await self._imdb_helper.async_advanced_title_search(
            search_params, first_page=first_page
        )
        res: List[schemas.MediaInfo] = []
        for edge in results:
            mediainfo = ImdbHelper.title_to_mediainfo(edge.node.title)
            res.append(mediainfo)
        return schemas.Response(success=True, data=res)

    async def imdb_trending(
        self, page: int = 1
    ) -> schemas.Response[List[schemas.MediaInfo]]:
        """返回显式统一响应格式的 IMDb 全站趋势数据。"""
        if not self._imdb_helper:
            return schemas.Response(success=True, data=[])
        title_types = ("tvSeries", "tvMiniSeries", "tvShort", "movie")
        first_page = False
        if page == 1:
            first_page = True
        search_params = SearchParams(
            title_types=title_types, sort_by="POPULARITY", sort_order="ASC"
        )
        results = await self._imdb_helper.async_advanced_title_search(
            search_params, first_page=first_page
        )
        res: List[schemas.MediaInfo] = []
        for edge in results:
            mediainfo = ImdbHelper.title_to_mediainfo(edge.node.title)
            res.append(mediainfo)
        return schemas.Response(success=True, data=res)

    async def imdb_discover(
        self,
        mtype: str = "series",
        country: str | None = None,
        lang: str | None = None,
        genre: str | None = None,
        company: str | None = None,
        sort_by: str = "POPULARITY",
        sort_order: str = "DESC",
        using_rating: bool = False,
        user_rating: list[int] = Query(None, alias="user_rating[]"),
        year: str | None = None,
        award: str | None = None,
        ranked_list: str | None = None,
        page: int = 1,
    ) -> schemas.Response[List[schemas.MediaInfo]]:
        """返回显式统一响应格式的 IMDb 探索数据。"""

        if not self._imdb_helper:
            return schemas.Response(success=True, data=[])
        title_type = ("tvSeries", "tvMiniSeries", "tvShort")
        if mtype == "movies":
            title_type = ("movie",)
        if user_rating and using_rating:
            user_rating_min = float(user_rating[0])
            user_rating_max = float(user_rating[1])
        else:
            user_rating_min = None
            user_rating_max = None
        genres = (genre,) if genre else None
        countries = (country,) if country else None
        languages = (lang,) if lang else None
        release_date_start = None
        release_date_end = None
        if year:
            if year == f"{datetime.now().year}":
                release_date_start = f"{datetime.now().year}-01-01"
            elif year.endswith("s"):
                decade = int(year[:-2])
                release_date_start = f"{decade}0-01-01"
                release_date_end = f"{decade}9-12-31"
            else:
                release_date_start = f"{year}-01-01"
                release_date_end = f"{year}-12-31"

        if not release_date_end:
            release_date_end = datetime.now().date().strftime("%Y-%m-%d")
        if sort_by == "POPULARITY":
            sort_order = "ASC" if sort_order == "DESC" else "DESC"
        awards = (award,) if award else None
        ranked_lists = (ranked_list,) if ranked_list else None
        first_page = False
        if page == 1:
            first_page = True
        search_params = SearchParams(
            title_types=title_type,
            genres=genres,
            sort_by=sort_by,
            sort_order=sort_order,
            rating_min=user_rating_min,
            rating_max=user_rating_max,
            countries=countries,
            languages=languages,
            release_date_end=release_date_end,
            release_date_start=release_date_start,
            award_constraint=awards,
            ranked=ranked_lists,
            company=company,
        )
        results = await self._imdb_helper.async_advanced_title_search(
            search_params, first_page=first_page
        )
        res: List[schemas.MediaInfo] = []
        for edge in results:
            mediainfo = ImdbHelper.title_to_mediainfo(edge.node.title)
            res.append(mediainfo)
        return schemas.Response(success=True, data=res)

    def get_api(self) -> List[Dict[str, Any]]:
        """
        获取插件API
        [{
            "path": "/xx",
            "endpoint": self.xxx,
            "methods": ["GET", "POST"],
            "summary": "API说明"
        }]
        """
        apis = [
            {
                "path": "/imdb-discover",
                "endpoint": self.imdb_discover,
                "methods": ["GET"],
                "auth": "bear",
                "summary": "IMDb探索数据源",
                "description": "获取 IMDb探索 数据",
                "response_model": schemas.Response[List[schemas.MediaInfo]],
            },
            {
                "path": "/imdb-trending",
                "endpoint": self.imdb_trending,
                "methods": ["GET"],
                "auth": "bear",
                "summary": "IMDb Trending",
                "description": "获取 IMDb Trending 数据",
                "response_model": schemas.Response[List[schemas.MediaInfo]],
            },
            {
                "path": "/imdb-top-250",
                "endpoint": self.imdb_top_250,
                "methods": ["GET"],
                "auth": "bear",
                "summary": "IMDb Top 250 Movies",
                "description": "获取 IMDb Top 250 Movies 数据",
                "response_model": schemas.Response[List[schemas.MediaInfo]],
            },
            {
                "path": "/trending",
                "endpoint": self.trending,
                "methods": ["GET"],
                "auth": "bear",
                "summary": "Trending on IMDb",
                "description": "获取 Trending on IMDb 数据",
                "response_model": schemas.Response[List[schemas.MediaInfo]],
            },
        ]
        return apis

    @staticmethod
    def imdb_filter_ui() -> List[dict]:
        """
        IMDb过滤参数UI配置
        """
        # 国家字典
        country_dict = {
            "US": "美国",
            "CN": "中国",
            "JP": "日本",
            "KR": "韩国",
            "IN": "印度",
            "FR": "法国",
            "DE": "德国",
            "IT": "意大利",
            "ES": "西班牙",
            "UK": "英国",
            "AU": "澳大利亚",
            "CA": "加拿大",
            "RU": "俄罗斯",
            "BR": "巴西",
            "MX": "墨西哥",
            "AR": "阿根廷",
        }

        cuntry_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in country_dict.items()
        ]

        # 原始语种字典
        lang_dict = {
            "en": "英语",
            "zh": "中文",
            "ja": "日语",
            "ko": "韩语",
            "fr": "法语",
            "de": "德语",
            "it": "意大利语",
            "es": "西班牙语",
            "pt": "葡萄牙语",
            "ru": "俄语",
        }

        lang_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in lang_dict.items()
        ]

        # 风格字典
        genre_dict = {
            "Action": "动作",
            "Adventure": "冒险",
            "Animation": "动画",
            "Biography": "传记",
            "Comedy": "喜剧",
            "Crime": "犯罪",
            "Documentary": "纪录片",
            "Drama": "剧情",
            "Family": "家庭",
            "Fantasy": "奇幻",
            "Game-Show": "游戏节目",
            "History": "历史",
            "Horror": "恐怖",
            "Music": "音乐",
            "Musical": "歌舞",
            "Mystery": "悬疑",
            "News": "新闻",
            "Reality-TV": "真人秀",
            "Romance": "爱情",
            "Sci-Fi": "科幻",
            "Short": "短片",
            "Sport": "体育",
            "Talk-Show": "脱口秀",
            "Thriller": "惊悚",
            "War": "战争",
            "Western": "西部片",
        }

        genre_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in genre_dict.items()
        ]

        # 排序字典
        sort_dict = {
            "POPULARITY": "人气",
            "USER_RATING": "评分",
            "RELEASE_DATE": "发布日期",
            "TITLE_REGIONAL": "A-Z",
        }

        sort_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in sort_dict.items()
        ]

        sort_order_dict = {"DESC": "降序", "ASC": "升序"}

        sort_order_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in sort_order_dict.items()
        ]

        year_dict = {
            str(year): str(year) for year in range(datetime.now().year, 2019, -1)
        }
        year_dict.update(
            {
                "2020s": "2020s",
                "2010s": "2010s",
                "2000s": "2000s",
                "1990s": "1990s",
                "1980s": "1980s",
                "1970s": "1970s",
            }
        )
        year_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in year_dict.items()
        ]

        award_dict = {
            "ev0000003-Winning": "奥斯卡奖",
            "ev0000223-Winning": "艾美奖",
            "ev0000292-Winning": "金球奖",
            "ev0000003-Nominated": "奥斯卡提名",
            "ev0000223-Nominated": "艾美奖提名",
            "ev0000292-Nominated": "金球奖提名",
            "ev0000003-bestPicture-Winning": "最佳影片",
            "ev0000003-bestPicture-Nominated": "最佳影片提名",
            "ev0000003-bestDirector-Winning": "最佳导演",
            "ev0000003-bestDirector-Nominated": "最佳导演提名",
            "ev0000558-Winning": "金酸莓奖",
            "ev0000558-Nominated": "金酸莓奖提名",
        }

        award_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in award_dict.items()
        ]

        ranked_list_dict = {
            "TOP_RATED_MOVIES-100": "Top 100",
            "TOP_RATED_MOVIES-250": "Top 250",
            "TOP_RATED_MOVIES-1000": "Top 1000",
            "LOWEST_RATED_MOVIES-100": "Bottom 100",
            "LOWEST_RATED_MOVIES-250": "Bottom 250",
            "LOWEST_RATED_MOVIES-1000": "Bottom 1000",
        }

        ranked_list_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in ranked_list_dict.items()
        ]

        companies = {
            "20th Century Fox": "20世纪福克斯",
            "DreamWorks": "梦工厂",
            "MGM": "米高梅",
            "Paramount": "派拉蒙",
            "Sony": "索尼",
            "Universal": "环球",
            "Walt Disney": "迪士尼",
            "Warner Bros.": "华纳兄弟",
            "HBO": "HBO",
            "Netflix": "Netflix",
            "Hulu": "Hulu",
            "Amazon Prime Video": "Amazon Prime",
            "Apple TV": "Apple TV",
            "British Broadcasting Corporation (BBC)": "BBC",
            "Tencent Video": "腾讯视频",
            "Youku": "优酷",
            "iQIYI": "爱奇艺",
            "China Central Television (CCTV)": "CCTV",
            "Huayi Brothers Media": "华谊兄弟",
            "Beijing Enlight Pictures": "光线传媒",
            "Bona Film Group": "博纳影业",
        }
        companies_ui = [
            {
                "component": "VChip",
                "props": {"filter": True, "tile": True, "value": key},
                "text": value,
            }
            for key, value in companies.items()
        ]

        return [
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "类型"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "mtype"},
                        "content": [
                            {
                                "component": "VChip",
                                "props": {
                                    "filter": True,
                                    "tile": True,
                                    "value": "series",
                                },
                                "text": "电视剧",
                            },
                            {
                                "component": "VChip",
                                "props": {
                                    "filter": True,
                                    "tile": True,
                                    "value": "movies",
                                },
                                "text": "电影",
                            },
                        ],
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "风格"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "genre"},
                        "content": genre_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "国家"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "country"},
                        "content": cuntry_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "语言"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "lang"},
                        "content": lang_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "年份"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "year"},
                        "content": year_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "奖项"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "award"},
                        "content": award_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {
                    "class": "flex justify-start items-center",
                },
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "出品方"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "company"},
                        "content": companies_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {
                    "class": "flex justify-start items-center",
                    "show": "{{mtype == 'movies'}}",
                },
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "排名"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "ranked_list"},
                        "content": ranked_list_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "排序依据"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "sort_by"},
                        "content": sort_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "排序方式"}],
                    },
                    {
                        "component": "VChipGroup",
                        "props": {"model": "sort_order"},
                        "content": sort_order_ui,
                    },
                ],
            },
            {
                "component": "div",
                "props": {"class": "flex justify-start items-center"},
                "content": [
                    {
                        "component": "div",
                        "props": {"class": "mr-5"},
                        "content": [{"component": "VLabel", "text": "评分"}],
                    },
                    {
                        "component": "VSwitch",
                        "props": {
                            "model": "using_rating",
                            "label": "启用",
                        },
                    },
                    {"component": "VDivider", "props": {"class": "my-3"}},
                    {
                        "component": "VRangeSlider",
                        "props": {
                            "v-model": "user_rating",
                            "thumb-label": True,
                            "max": "10",
                            "min": "1",
                            "step": "1",
                            "hide-details": True,
                        },
                    },
                ],
            },
        ]

    @eventmanager.register(ChainEventType.DiscoverSource)
    def discover_source(self, event: Event):
        """
        监听识别事件
        """
        if not self._enabled:
            return
        event_data: DiscoverSourceEventData = event.event_data
        imdb_source = schemas.DiscoverMediaSource(
            name="IMDb",
            media_source=MediaSource.IMDb,
            api_path="plugin/ImdbSource/imdb-discover",
            filter_params={
                "mtype": "series",
                "company": None,
                "contentRating": None,
                "country": None,
                "genre": None,
                "lang": None,
                "sort_by": "POPULARITY",
                "sort_order": "DESC",
                "status": None,
                "year": None,
                "user_rating": [1, 10],
                "using_rating": False,
                "award": None,
                "ranked_list": None,
            },
            depends={"ranked_list": ["mtype"]},
            filter_ui=self.imdb_filter_ui(),
            mediaid_prefix="imdb",
        )
        if not event_data.extra_sources:
            event_data.extra_sources = [imdb_source]
        else:
            event_data.extra_sources.append(imdb_source)

    @eventmanager.register(ChainEventType.MediaRecognizeConvert)
    async def async_media_recognize_covert(self, event: Event):
        if not self._enabled:
            return
        event_data: MediaRecognizeConvertEventData = event.event_data
        if not event_data:
            return
        if event_data.target_media_source != MediaSource.TMDB:
            return
        if event_data.media_source != MediaSource.IMDb:
            return
        tmdb_id = await self._imdb_helper.async_imdb_to_tmdb(event_data.media_id)
        if tmdb_id is not None:
            event_data.media_dict.update(
                {
                    "id": tmdb_id,
                    "media_source": MediaSource.TMDB,
                    "media_id": str(tmdb_id),
                }
            )

    @eventmanager.register(ChainEventType.RecommendSource)
    def recommend_source(self, event: Event):
        if not self._enabled:
            return
        event_data: RecommendSourceEventData = event.event_data
        if not event_data:
            return
        imdb_trending: schemas.RecommendMediaSource = schemas.RecommendMediaSource(
            name="IMDb Trending",
            api_path="plugin/ImdbSource/imdb-trending",
            type="Rankings",
        )
        imdb_top_250: schemas.RecommendMediaSource = schemas.RecommendMediaSource(
            name="IMDb Top 250 Movies",
            api_path="plugin/ImdbSource/imdb-top-250",
            type="Movies",
        )
        trending_source = [imdb_trending, imdb_top_250]
        for interest in self._interests:
            source_type = "Rankings"
            if interest in INTERESTS_ID["Anime"]:
                source_type = "Anime"
            elif interest in ["Sitcom"]:
                source_type = "TV Shows"
            source = schemas.RecommendMediaSource(
                name=f"Trending {interest} on IMDb",
                api_path=f"plugin/ImdbSource/trending?interest={urllib.parse.quote(interest)}",
                type=source_type,
            )
            trending_source.append(source)
        if not event_data.extra_sources:
            event_data.extra_sources = trending_source
        else:
            event_data.extra_sources.extend(trending_source)

    def recognize_media(
        self,
        meta: MetaBase = None,
        mtype: MediaType = None,
        media_source: MediaSource | None = None,
        media_id: str | None = None,
        **kwargs,
    ) -> Optional[MediaInfo]:
        """
        识别媒体信息
        :param meta: 识别的元数据
        :param mtype: 识别的媒体类型
        :param media_source: 媒体数据源
        :param media_id: 数据源原生 ID
        :return: 识别的媒体信息，包括剧集信息
        """
        if not self._enabled:
            return None
        return self._imdb_helper.recognize_media(
            meta=meta,
            mtype=mtype,
            media_source=media_source,
            media_id=media_id,
            add_tmdb_id=self._add_tmdbid,
        )

    async def async_fetch_staff_picks(self):
        data = await self._imdb_helper.async_fetch_staff_picks(self._chinese_component)
        if data:
            self._staff_picks_cache = data

    async def async_recognize_media(
        self,
        meta: MetaBase = None,
        mtype: MediaType = None,
        media_source: MediaSource | None = None,
        media_id: str | None = None,
        **kwargs,
    ) -> Optional[MediaInfo]:
        """
        异步识别媒体信息
        :param meta: 识别的元数据
        :param media_source: 媒体数据源
        :param media_id: 数据源原生 ID
        :param mtype: 识别的媒体类型
        :return: 识别的媒体信息，包括剧集信息
        """
        if not self._enabled:
            return None
        return await self._imdb_helper.async_recognize_media(
            meta=meta,
            mtype=mtype,
            media_source=media_source,
            media_id=media_id,
            add_tmdb_id=self._add_tmdbid,
        )

    @eventmanager.register(EventType.PluginReload)
    def reload(self, event):
        """
        响应插件重载事件
        """
        plugin_id = event.event_data.get("plugin_id")

        if plugin_id == self.__class__.__name__:
            Scheduler().update_plugin_job(plugin_id)
