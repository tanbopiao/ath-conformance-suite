---
name: ath-conformance-suite
description: 对 ATH 网关做端到端一致性验证的开源测试套件：准备测试代理凭证后一条命令跑全套一致性用例。
---

# ATH 一致性套件（ATH Conformance Suite）

当用户要验证一个 ATH 1.0 网关实现是否符合协议时使用。需向被测网关运营方申请测试代理凭证（client_id/client_secret/client_did）。

## 用法

```bash
python3 ath_conformance/runner.py https://api.example.com --config config.json
```

## 输出说明

逐项一致性用例的通过与失败明细；失败项带协议条款定位。
