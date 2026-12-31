from __future__ import annotations

from typing import Any

from session_svc.grids.questions.rules import Question


def _q(
    title: str,
    question: str,
    answer_type: str = "text",
    unit: str = "",
    *,
    options=(),
    guidance="",
    rule=None,
) -> dict:
    return Question(
        title=title,
        question=question,
        answer_type=answer_type,
        unit=unit,
        options=list(options),
        guidance=guidance,
        flag_rule=dict(zip(("when", "value", "note"), rule, strict=False)) if rule else None,
    ).model_dump()


STARTER_SETS: list[dict[str, Any]] = [
    {
        "set_id": "starter-credit-agreement",
        "name": "Credit agreement terms",
        "description": "Parties, size, pricing, covenants and the terms lenders argue about.",
        "questions": [
            _q("Borrower", "Who is the borrower? Give its full legal name."),
            _q("Agreement date", "What is the date of the agreement?", "date"),
            _q(
                "Facility size",
                "What is the total amount of all commitments under the agreement?",
                "number",
                "$m",
            ),
            _q("Facilities", "Which facilities does it provide, with the amount of each?", "list"),
            _q(
                "Maturity",
                "When does the term loan mature? If there is no term loan, when does the main facility mature?",
                "date",
            ),
            _q(
                "Margin",
                "What margin over the reference rate applies at closing?",
                "number",
                "bps",
                guidance="If pricing steps with leverage, give the margin that applies at closing.",
            ),
            _q("Rate floor", "What is the reference rate floor?", "number", "%"),
            _q(
                "Leverage covenant",
                "What is the maximum leverage ratio the borrower must maintain at closing?",
                "number",
                "x",
                guidance="Give the first test level if it steps down.",
                rule=("above", "6", "High for a maintenance test."),
            ),
            _q(
                "Coverage covenant",
                "What is the minimum interest coverage ratio the borrower must maintain?",
                "number",
                "x",
            ),
            _q(
                "Covenant type",
                "Do the financial covenants always apply, or only when the revolver is drawn past a threshold?",
                "choice",
                options=("Always tested", "Springing", "None"),
                rule=("is", "None", "There is no financial covenant."),
            ),
            _q("Equity cure", "May the owners cure a covenant breach with new equity? Say how often if so."),
            _q(
                "EBITDA add-backs",
                "Is there a cap on cost savings and synergies added back to EBITDA?",
                "yes_no",
                rule=("is", "No", "Add-backs are uncapped."),
            ),
            _q("Change of control", "What happens on a change of control?"),
            _q("Governing law", "Which law governs the agreement?"),
        ],
    },
    {
        "set_id": "starter-nda",
        "name": "NDA review",
        "description": "Who is bound, for how long, and the terms that usually need changing.",
        "questions": [
            _q("Counterparty", "Who is the other party to the agreement?"),
            _q("Effective date", "What is the effective date?", "date"),
            _q(
                "Mutual",
                "Do the confidentiality obligations bind both parties?",
                "yes_no",
                rule=("is", "No", "Only one side is bound."),
            ),
            _q(
                "Term",
                "How long do the confidentiality obligations last, in months?",
                "number",
                "months",
                rule=("above", "24", "Longer than two years."),
            ),
            _q("Non-solicit", "Is there a restriction on hiring or soliciting employees? Give its length."),
            _q(
                "Standstill",
                "Is there a standstill on buying the company's securities?",
                "yes_no",
                rule=("is", "Yes", "Check with compliance before trading."),
            ),
            _q("Permitted recipients", "Who may the information be shared with?", "list"),
            _q("Return or destroy", "Must the information be returned or destroyed on request?", "yes_no"),
            _q(
                "Residuals clause",
                "Is there a residuals clause covering information kept in memory?",
                "yes_no",
                rule=("is", "Yes"),
            ),
            _q("Governing law", "Which law governs the agreement?"),
        ],
    },
    {
        "set_id": "starter-financials",
        "name": "Financial statement basics",
        "description": "Headline numbers for the latest full year, ready to compare across companies.",
        "questions": [
            _q("Company", "Which company do the statements cover?"),
            _q("Year end", "What is the end date of the latest full year covered?", "date"),
            _q("Revenue", "What was total revenue for the latest full year?", "number", "$m"),
            _q("Prior revenue", "What was total revenue for the year before?", "number", "$m"),
            _q(
                "EBITDA",
                "What was EBITDA for the latest full year, as the company reports it?",
                "number",
                "$m",
                guidance="Leave it as not stated if the document doesn't give an EBITDA figure. Don't calculate one.",
                rule=("below", "0", "EBITDA is negative."),
            ),
            _q(
                "Net income",
                "What was net income for the latest full year?",
                "number",
                "$m",
                rule=("below", "0", "The company made a loss."),
            ),
            _q("Total debt", "What was total debt at year end?", "number", "$m"),
            _q("Cash", "What were cash and cash equivalents at year end?", "number", "$m"),
            _q(
                "Operating cash flow",
                "What was net cash from operating activities for the latest full year?",
                "number",
                "$m",
                rule=("below", "0", "Operations used cash."),
            ),
            _q(
                "Audit opinion",
                "What kind of audit opinion was given?",
                "choice",
                options=("Unqualified", "Qualified", "Adverse", "Disclaimer", "Not audited"),
                rule=("is_not", "Unqualified"),
            ),
            _q(
                "Going concern",
                "Do the statements or the auditor raise doubt about the company as a going concern?",
                "yes_no",
                rule=("is", "Yes", "Read the auditor's paragraph."),
            ),
        ],
    },
    {
        "set_id": "starter-lease",
        "name": "Lease abstract",
        "description": "The terms of a commercial lease that drive its cost and its end.",
        "questions": [
            _q("Tenant", "Who is the tenant?"),
            _q("Landlord", "Who is the landlord?"),
            _q("Premises", "What is the address of the premises?"),
            _q("Area", "What is the rentable area?", "number", "sq ft"),
            _q("Start date", "When does the term start?", "date"),
            _q("End date", "When does the term end?", "date"),
            _q("Annual rent", "What is the base rent for the first full year?", "number", "$"),
            _q("Rent increases", "How does the rent increase during the term?"),
            _q("Renewal options", "What options does the tenant have to renew?"),
            _q(
                "Early termination",
                "May the tenant end the lease early? Give the conditions.",
                rule=("not_stated", "", "No early exit found."),
            ),
            _q("Security deposit", "How much is the security deposit?", "number", "$"),
            _q("Assignment", "Does the tenant need the landlord's consent to assign or sublet?", "yes_no"),
        ],
    },
]
