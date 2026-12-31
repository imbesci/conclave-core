"""Whether a figure in a source is about the same thing as the claim: the same company, the same metric, and the same
standing (reported, forecast, replaced). Finding the number is not enough: in a peer comparison every company has a
leverage figure. Anything not certain here is left for the checker agent."""

from __future__ import annotations

import re

_NAME_RE = re.compile(r"(?<![\w$€£¥.])[A-Z][\w&’'-]*")


_POSSESSIVE_RE = re.compile(r"[’']s?$")


_STARTS_RE = re.compile(r"(?:^|[.!?:|·\n•]|\s[-*])[\s\"“'(*]*$")


_NOT_NAMES = frozenset(
    """
    a an and are as at be by for from has have he her his i if in into is it its no not of on or our she so some that the
    their there these they this those to under was we were what when where which while who will with
    january february march april may june july august september october november december jan feb mar apr jun jul aug sep
    sept oct nov dec monday tuesday wednesday thursday friday saturday sunday
    ebitda ebitdar ebit eps roe roa roic roce sofr libor euribor sonia usd eur gbp jpy chf cad aud cny inr sek nok dkk us uk eu
    fy ytd ltm ntm ttm yoy qoq mom cagr capex opex fcf ffo affo noi aum nav irr moic dscr ltv arr mrr gaap ifrs gdp cpi npl
    oid tlb tla rcf abl bps pp kpi p&l sg&a r&d cogs dso dpo dio wacc dcf ev
    acquisition actual adj adjusted administrative affiliate after aggregate agreement amendment amortization amount
    analyst analysts annex annual appendix applicable approximately article assets asset audit autumn availability
    available average balance bank base basket before between board bond bonds borrower borrowing borrowings business
    capital cash category certificate change chapter chart clause closing collateral coverage cold-chain committee
    commitment commitments company compared compliance condensed consolidated core cost costs coupon covenant covenants
    credit current customer customers date debt default definition deposit deposits depreciation disposition
    distribution dividend dividends during earnings effective employees enterprise equity equivalents event except
    excess excluding exhibit expenditures expense expenses exposure facility fee fees figure filing final financial
    first fiscal fixed floating floor flow footnote free full-year further goods gross group growth guarantor guidance
    headcount headroom highlights historical income including incurrence indebtedness indenture interest inventory
    issuance issuer item items key lease lender lenders leverage liabilities lien limit line liquidity loan loans loss
    losses lower maintenance mandatory management margin market maturity maximum memorandum metric metrics minimum net
    net-debt non-cash non-current non-gaap non-performing note notes notwithstanding number occupancy operating
    operations optional original outstanding overview page paragraph parent part payable payables payment peer peers per
    period permitted pre-tax prepayment presentation price pricing prior profit projected property prospectus provided
    pursuant quarter quarterly range rate ratio receivable receivables recital recovery redemption repayment report
    reported requirement results restricted revenue revenues revolver revolving sales schedule scheduled second section
    secured segment senior service sheet source sponsor spread springing statement statements stock subject sublimit
    subordinated subsidiaries subsidiary summary table target tax taxes term test the third through total tranche
    trustee unless unrestricted unsecured until upon upper utilization valuation value voluntary volume weighted within
    working year yield
    """.split()
)


_LIGHT = frozenset(
    """
    totaled totalled totaling stood reached remained reported reports ended ends came amounted equals equal carry carries bear
    bears pays currently latest recent recorded posted achieved delivered generated ratio level levels figure amount
    company companys full-year annum according shows showed covers covered around across below above under over versus against
    follows following based basis approximately consolidated reported
    however overall meanwhile additionally moreover furthermore also therefore thus hence today notably importantly finally
    specifically similarly likewise separately together again still yet first next last then instead despite although though
    because given please note key main summary result results performance management company group per see using within
    """.split()
)


_MODIFIERS = frozenset(
    """
    net gross adjusted total senior secured unsecured subordinated operating current non-current average median organic
    minimum maximum pro-forma pro diluted basic cumulative undrawn drawn committed available unrestricted restricted
    recovery first second third incremental same-store
    """.split()
)


_METRICS = frozenset(
    """
    revenue sales ebitda ebit debt cash income profit margin leverage coverage interest expense cost capex assets equity
    liquidity headroom fee fees spread coupon yield dividend rent lease inventory receivables payables tax taxes
    amortization depreciation valuation headcount backlog churn occupancy utilization
    """.split()
)


_STANDING = (
    frozenset(
        """forecast forecasts forecasted forecasting expect expects expected expecting expectation expectations estimate
        estimates estimated projected projection projections projects consensus guidance guided target targets targeting targeted
        budget budgeted planned plans anticipate anticipates anticipated outlook could would might potential hypothetical assumes
        assumed assuming scenario downside upside will should shall may likely seen set plan case stress if unless
        proposed intended intends hopes""".split()
    ),
    frozenset(
        """previously formerly originally restated superseded initially amended revised prior previous earlier ago last
        then prior-year year-ago""".split()
    ),
)


_UP_MOVES = frozenset(
    "rose rise rises rising up increase increased increases grew grow grows growing growth gain gained higher improved widened expanded".split()
)


_DOWN_MOVES = frozenset(
    "fell fall falls falling down decrease decreased decreases decline declined declines lower dropped drop shrank narrowed contracted reduced reduction cut".split()
)


_MOVES = _UP_MOVES | _DOWN_MOVES | frozenset({"changed", "change"})


_WORD_RE = re.compile(r"[a-z][a-z&-]*")


_MONTHS = frozenset(
    """january february march april may june july august september october november december jan feb mar apr jun jul aug sep
    sept oct nov dec""".split()
)


_GLUE = frozenset(
    """
    the and for from has have had its was were are been being that this these those with into onto upon than then when while
    which who whose where will would shall should can could may might must did does not but per via out off also only just
    now both all any each some such more less most about after before between during since until through again once here
    there year years quarter half month months end ending week million billion thousand usd eur gbp percent pct bps times turns
    how what our their they them his her him you your
    """.split()
)


_ELSEWHERE = frozenset(
    """parent sponsor sector industry peer peers competitor competitors rival rivals subsidiary subsidiaries affiliate affiliates
    guarantor guarantors segment division unit market median average pro-forma combined if unless case
    stress assuming would could should will""".split()
)


_SHORT_BUT_TELLING = frozenset({"if", "up", "no", "vs", "ex"})


_PLAIN = (
    (
        _LIGHT
        - frozenset(
            """above below under over versus against first next last then again still instead despite although
        though performance bear bears around across following separately""".split()
        )
    )
    | (
        _GLUE
        - frozenset(
            """would shall should can could may might must will not than then before after until since through
        once per via out off only more less most between during upon while when where again""".split()
        )
    )
    | frozenset(
        """january february march april may june july august september october november december jan feb mar apr jun jul
        aug sep sept oct nov dec fiscal period date close closing closed actual total usd ebitda-based inc corp corporation ltd llc plc
        holdings limited co during metric item value unit units borrower issuer committee board completed taking bringing
        leaving maintains maintained providing provides holds held year-end quarter-end period-end month-end say says said source
        per cent pence cents company's released ranges strong compliance identified
        """.split()
    )
)
