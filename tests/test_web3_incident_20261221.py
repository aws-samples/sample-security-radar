"""A web3 incident is a theft of a named victim, not every report with 「loss」 in it (live 2026-12-21, decision 2026-12-21).

An analyst's forecast (「…Despite an Expected $20 Billion Loss in 2027」) opened the bucket that later absorbed the Binance
theft and became a P0; a 10-K (「…confirms $548M loss in audited 10-K」) raised that bucket to P0. In 45 days about 5% of
the web3 events were opened by such reports: court steps (「…被判 6 年监禁」 P1 $95M, 「China hands illegal Bitcoin miner
six-year sentence for using stolen power」 $10B, 「…serve court orders in $6.3B hack」 $6.3B), treasury sales at a loss
(P1 $116M), coins presumed lost (P1 $14.7B), traders' results. They are not incidents (signals.web3_incident) and their
figures are context, never a stolen amount (signals.amount_kind / amount_mentions). Titles are the live ones, verbatim,
unless marked constructed."""
import pytest

from radar import signals

NOT_INCIDENTS = [
    # a forecast, a filing, a write-down, a book loss
    "Morgan Stanley Sees Anthropic Stock Up 44% Despite an Expected $20 Billion Loss in 2027",
    "Forward Industries confirms $548M loss in audited 10-K as Solana treasury halves",
    "英伟达计提 18 亿美元资产减值损失",
    "彭博社：Tether 黄金及比特币持仓账面损失或达 60.6 亿美元",
    "路透：Trump Media 投资者损失或超 22 亿美元，特朗普持股价值仍达 4.6 亿美元",
    # a sale at a loss, a trader's own result
    "Tony G Corp sells half its bitcoin at a loss, buys copper shares",
    "Ethereum treasury firm BTCS sold ether at a loss to keep $64 million Aave loan healthy",
    "Whale DNLo13 sold all 1.69M $TRUMP ($1.96M) that he bought at $1.9 a month ago, taking a ~$1.25M loss.",
    "Ethereum (ETH) Whale Who Bought at $4,752 Now Sits on a $96M Loss",
    "AguilaTrades(@AguilaTrades) lost all 6 trades in the past 24 hours, for a total loss of $2.68M!",
    "10 tokens traded, 10 losses. Not a single winning trade! This guy has lost $192.5K in total!",
    "Buy the Top, Sell the Bottom: How This ETH Trader Lost $25 Million?",
    "◎鲸鱼先是价值 $3370 万的 BTC 多单在昨晚 11 点的下跌中被清算，损失 $62 万。",   # a liquidation, not 遭清算
    "【某交易员 10 小时内遭 7 次清算，共损失约 1645 万美元】",
    "Texas lost half of its $10 million Bitcoin investment",
    "赵长鹏：币安因未立即抛售FTT损失约5.8亿美元",
    # coins presumed lost
    "$14.7B in ‘Lost’ Bitcoin Has Moved Since 2018: Report",
    "Another $24M of Irish Drug Dealer's 'Lost' Bitcoin Moves to Coinbase",
    "Galaxy Says Wallet Moves Inflated Bitcoin Loss Data",
    # a court's or a prosecutor's step in an old case
    "Scattered Spider 成员因盗取加密货币被判 6 年监禁",
    "China hands illegal Bitcoin miner six-year sentence for using stolen power",
    "Nest Clearing and Custody uses Bitcoin blockchain to serve court orders in $6.3B hack",
    "韩国首起 DEX Rug Pull 起诉案二审宣判，主犯 EtherFather 维持 4 年有期徒刑",
    "ZachXBT：涉嫌盗取逾400万美元的 Daytwo 已被美国执法部门逮捕并起诉",
    "苏格兰男子狱中策划盗取最高 270 万美元加密资产未遂，被判 8 年监禁",
    "美国上诉法院裁定 Circle 无需赔偿 100 万美元误转稳定币损失",
    "Bronx man charged with $6M crypto theft in Coinbase impersonation fraud",
    "加密投资诈骗案主谋认罪，受害者损失约 6200 万美元",
    "US judge acquits brothers accused of $25M Ethereum MEV exploit",
    "2024年损失5500万美元的某巨鲸起诉Coinbase，指控其拒绝归还被盗资金",   # 「拒绝归还」 is no return
    "Whale who lost $55M in 2024 sues Coinbase for refusing to return stolen funds",   # constructed: the same, in English
]


@pytest.mark.parametrize("title", NOT_INCIDENTS)
def test_a_report_that_is_no_theft_opens_no_incident(title):
    assert not signals.web3_incident(title), title


@pytest.mark.parametrize("title", NOT_INCIDENTS + [
    "某巨鲸超1.4亿美元多头仓位过去两日遭完全清算，损失1769万美元",     # a liquidation (no incident since v1.6.70)
])
def test_its_figures_are_context_not_a_stolen_amount(title):
    assert "loss" not in [k for _, k in signals.amount_mentions(title)], signals.amount_mentions(title)
    assert signals.amount_kind(title) != "loss"


# P0 / P1 web3 events of the last 45 days judged genuine, with the measure each headline figure had on 9f2b4e6
INCIDENTS = [
    ("ACryptoS：金库遭攻击损失约66.5万美元，项目宣布停运", ["loss"]),
    ("某用户因在以太坊上签署钓鱼签名损失30.3万美元代币", ["loss"]),
    ("Arcus 因子账户记账漏洞遭攻击，约 223 万枚 USDG 被提取，平台已全额弥补损失", []),
    ("Safe Wallet Drained of $6.4 Million via Roles Module", ["loss"]),
    ("Base网络上B18协议遭遇攻击，已损失40.45万美元", ["loss"]),
    ("Ledger User Reports $320,000 Loss, Citing Berlin Purchase", ["loss"]),
    ("Bitquery：Ledger 相关盗窃涉及 16 个钱包，损失约 168 万美元", ["loss"]),
    ("Ethereum block builders received the most in a $3.4 million vault hack, data shows", ["loss"]),
    ("Gnosis Safe 多签钱包疑似遭攻击，损失约 645 万美元", ["loss"]),
    ("Ledger硬件钱包篡改事件蔓延至迪拜，两用户损失约60.4万美元", ["loss"]),
    ("跨链协议 Chainflip 遭攻击，约 486 万美元资产被转出", ["loss"]),
    ("Chainflip 以太坊金库遭攻击，损失约 486 万美元资产", ["loss"]),
    ("Drift Loses Estimated $200M in Solana Exploit, DRIFT Token Falls 20%", ["loss"]),
    ("Fluidkey Says Unpatched Tool Enabled $1.6 Million Hack", ["loss"]),
    ("Trezor与Exodus用户同一iPhone上被盗逾60万美元，原因未明", ["loss"]),
    ("Base 链协议 B18TimeBank 遭攻击，约 40.45 万美元流出", ["loss"]),
    ("Krystal 遭受攻击损失约 31 万美元，将全额赔偿受影响用户", ["loss"]),
    ("Operation Silent Payout: hackers steal $265,000 through legitimate payment systems", ["loss"]),
    ("Arbitrum生态Dory遭攻击，损失约231万美元", ["loss"]),
    ("Maverick Protocol在BSC和ETH上遭攻击，损失约18万美元", ["loss"]),
    ("【Superfluid：9 种 Super Token 储备被盗约 95 万美元】", ["loss"]),
    ("【ZachXBT：Ledger 用户因官方经销商植入事件损失超 1.05 亿美元】", ["loss"]),
    ("Hyperliquid 四个账户 492 万美元遭盗，攻击者利用 API 密钥操纵机器人买入“空气币”", ["loss"]),
    ("MSTFinance遭攻击，攻击者通过闪电贷从池中提取约260万美元", ["loss"]),
    ("DeFi protocol collected $2.68 million in fees as a hack wiped out $9.9 million in its deposits", ["loss", "loss"]),
    ("香港男子遭网恋诈骗损失逾 1500 万港元以太坊", []),
    ("【Trezor 用户向假客服透露助记词后被盗 1459 枚 BTC 与 205 万枚 LTC，损失 2.82 亿美元】", ["loss"]),
    ("Initia hit with $3.5 million exploit in third attack in less than two months", ["loss"]),
    ("Dymension Hub 遭攻击损失约 37.9 万美元，已启动 eIBC 熔断机制", ["loss"]),
    ("CertiK reports $155K loss in OmniPair V1 exploit affecting 27 Solana pools", ["loss"]),
    ("Drift v1 遭漏洞攻击损失约 54 万 USDC，涉及原用户未领取的退款资金", ["loss"]),
    ("BSC链上BFZ代币疑似遭攻击，损失约12.73万美元", ["loss"]),
    ("Hydration 遭遇攻击损失约 1421 ETH，其余受影响资金已冻结并向攻击者发送链上赏金提议", []),
    ("Panoptic Halts V2 Options Markets After Funds Drained", []),
    ("Reflect pauses eHYUSD market after $9.86 million exploit", ["loss"]),
    ("Fusionist 遭攻击，约 187 万美元经 Tornado Cash 转移", ["context"]),
    ("MYTH Vault Loses 777,349 USDT in BNB Chain Attack", ["loss"]),
    ("Blockaid监测到MYTH正遭攻击，攻击者通过闪电贷操纵MYTH/USDT池价格，从金库转出约77.7万美元USDT", ["loss"]),
    ("Specter Estimates $4.97M Loss in Suspected TAC Bridge Hack", ["loss"]),
    ("EVAA Protocol 确认遭遇安全事件，涉及约 79.6 万枚 USDT 及 49.4 万枚 TON，协议已临时冻结", ["loss"]),
    ("【GALA 以太坊跨链桥疑似遭攻击，攻击者将约 617 枚 ETH 转入 Tornado Cash】", []),
    ("DexFinance在Base、Arbitrum和Robinhood Chain遭攻击，约120万美元用户LP仓位被转至攻击者钱包", ["loss"]),
    ("Sui 生态 Kai Finance 遭漏洞攻击，预计损失约 44.8 万美元", ["loss"]),
    ("TAC Bridge 疑遭攻击，预计损失 497 万美元", ["loss"]),
    ("Supra 主网漏洞致约 20.7 亿枚 SUPRA 被盗，已暂停跨链桥", []),
    ("Coinbase Hit By Another Data Breach", []),
    ("Hydration Reports $2.23 Million Outflow After Exploit", ["loss"]),
    ("IOTA EVM因跨链USDT转账安全事件暂停，受影响金额约30万美元", ["loss"]),
    ("Latitude server outage hits Solana validators, users report stolen funds", []),
    ("ApeCoin（lol）跨链桥疑遭攻击，涉及约 990 万美元 APE", ["loss"]),
    ("【Lighter 疑似遭攻击，相关地址提取约 1039 万 USDC 后兑换为 ETH】", ["context"]),
    ("BNB Chain 上的 Pots Money 遭攻击，约 571 万美元 USDT 被转出", ["loss"]),
    ("Mystery $106 Million Crypto Theft Hits EU Entity Days After Binance Hack", ["loss"]),
    ("How a group-chat crypto scam drained $37M from Americans", ["loss"]),
    # constructed: a theft headline that also names positions — the theft word wins, as in web3_incident
    ("Protocol exploited: users lost $4M as leveraged long positions were liquidated", ["loss"]),
]


@pytest.mark.parametrize(("title", "kinds"), INCIDENTS)
def test_a_real_theft_is_still_an_incident_with_its_stated_loss(title, kinds):
    assert signals.web3_incident(title), title
    assert [k for _, k in signals.amount_mentions(title)] == kinds, signals.amount_mentions(title)


def test_a_court_step_in_an_incident_reports_body_does_not_undo_it():
    """The veto reads the headline: a body recalls earlier cases (constructed body)."""
    blob = "Chainflip 以太坊金库遭攻击，损失约 486 万美元资产\n此前一名盗取加密货币的黑客已被判 6 年监禁。"
    assert signals.web3_incident(blob)


@pytest.mark.parametrize("title", [
    "美国司法部提起诉讼，寻求没收币安黑客事件中超 10 亿美元被盗加密资产",
    "US sues to seize $1.1 billion in crypto stolen by North Korean hackers",
])
def test_a_seizure_through_the_courts_keeps_its_freeze(title):
    """A seizure / forfeiture is a freeze (_FROZEN): the Binance frozen total is built from these reports."""
    assert signals.web3_incident(title)
    assert signals.amount_kind(title) == "frozen"


def test_a_fund_outflow_without_a_loss_word_is_still_context():
    """The v1.6.70 fund-flow guard (amount_kind / _stretch_kind) still matters where the headline-level veto above does
    not reach: no loss word (constructed; the live 「Bitcoin ETFs Lost a Record $6.2 Billion」 now meets both)."""
    title = "Bitcoin ETF outflows reach $1.2 billion in losses"
    assert signals.amount_kind(title) == "context"
    assert signals.amount_mentions(title) == [(1_200_000_000.0, "context")]


def test_crypto_theft_in_a_year_is_a_tally():
    title = "Crypto theft in 2026: losses exceed $10 billion"      # live ev_5162: still a $9B 「theft」 on 9f2b4e6
    assert signals.is_digest(title) and signals.digest_kind(title) == "loss-tally"
