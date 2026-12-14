# 来源与许可登记

仓库 [MIT 许可](LICENSE) 不自动覆盖外部代码。下表是引用线索，不是授权证明或完整物料清单。

| 对象 | 本仓库证据 | 类型和待确认事项 |
|---|---|---|
| 原生源码、插件、脚本 | 首次提交 `0dbd712` | 原作者逐文件确认原创、引用或改写；许可证头检索未能确认归属 |
| Adaptix Framework / Extension-Kit | [资料表](CATALOG.md)、[源码注释](bof/potato_tail.c#L12) | 接口参考；未见跟踪的 vendor 目录，不能据此推断是否复制代码 |
| Python cryptography | [导入位置](scripts/test_bof.py#L37) | 外部包，仓库未声明具体版本或随附许可 |
| MinGW-w64、binutils | [工作流](.github/workflows/build.yml) | 构建工具，不等于仓库内源码；环境版本未固定 |
| actions/checkout、upload-artifact、download-artifact、softprops/action-gh-release | [工作流](.github/workflows/build.yml) | 外部服务依赖，当前按主版本引用，未锁定提交 |

## 统一登记规则

项目自有且有权授权的部分沿用 MIT。上游文件保留原始版权和许可证，不将其批量改标 MIT。仅作资料引用不等于已包含源码。保留原许可证也不自动解决组合分发的兼容性问题。

- MIT、BSD：按原文保留声明、条件和免责条款，核对署名与禁止背书要求。
- Apache-2.0：核对许可证副本、修改说明、适用的 NOTICE 和署名要求。
- GPL、AGPL 或自定义条款：核对具体版本、例外和分发方式；需要时提交专业审查。
- 无明确许可或来源不明：先取得书面授权，未确认前不复制或再分发。

同一来源、版本和许可的多个文件共用一行，路径范围有例外时单列。上表是线索，不代表审查已通过。

引入外部内容时记录：文件路径、来源链接、上游提交、许可证原文位置、修改范围、署名要求、核对人和日期。无法确认再分发权时，暂停分发相关内容。对应 [K01](docs/KNOWN_ISSUES.md)。
