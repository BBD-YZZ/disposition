# 供应商观察说明

下表只用于解读已选摘要。以摘要里实际提供的字段为准。

| 供应商 | 解释时核对 |
| --- | --- |
| FOFA | 区分域名、服务和 TLS 证书。证书中的其他名称只表示证书关联。查询时刻与记录更新时刻分别标注。[FOFA API](https://fofa.info/api) |
| 奇安信鹰图 | 区分本次所查标识与返回的主机、站点等观察对象。只有来源明确的观测时间才作为证据。[奇安信鹰图帮助中心](https://hunter.qianxin.com/home/helpcenter) |
| hunter.how | 将更新时间与此次查询时间分开。业务拒绝、额度受限和缺少成功状态的空列表均标为无法核验。[hunter.how API](https://hunter.how/search-api) |
| Shodan | 单个公网 IP 的摘要表示该地址在近 30 天索引中有无记录，仅包含查询时间。若操作者另有服务观察，按其实际提供的 IP、端口和观测时间说明。共享 IP 上的多个名字分别记录归属不确定性。[Shodan API](https://developer.shodan.io/api) · [数据时间范围](https://help.shodan.io/mastery/data_timeline) |
| ZoomEye | 先核实记录类型是域名、主机还是服务。证书摘要表示指定 IP 上按 SHA-1 匹配的索引状态。账户鉴权或套餐状态只用于解释该次查询的可用性。[ZoomEye 官方手册](https://github.com/knownsec/ZoomEye-python/blob/master/api.md) |
| 360 Quake | 区分 IP 服务观察和域名关联。仅用摘要实际给出的时间描述观测时效。[360 Quake 官方客户端](https://github.com/360quake/quake_rs) |
| VirusTotal | 分别说明域名和 IP 的分析对象。引用检测分类时带上分析时间、来源及计数口径，将分类标为第三方信誉情报。[域名对象](https://docs.virustotal.com/reference/domains-object) · [IP 对象](https://docs.virustotal.com/reference/ip-object) |
| ProjectDiscovery Chaos | 区分 DNS 数据集的名称关联和统计汇总。仅有计数时给出数量结论，具体名称、观测时间及当前归属仍待核实。[Chaos 文档](https://chaos.projectdiscovery.io/docs) |
| SecurityTrails | 区分 DNS 历史记录、注册信息和调用状态。有时间区间时保留边界。HTTP 429 标为无法核验。[SecurityTrails 文档](https://docs.securitytrails.com/docs/overview) |
