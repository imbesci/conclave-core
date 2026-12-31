from __future__ import annotations

_SANDBOX_LOADERS = frozenset(
    {
        "open",
        "load",
        "load_table",
        "load_workbook",
        "ExcelFile",
        "read_csv",
        "read_excel",
        "read_parquet",
        "read_json",
        "read_table",
        "read_fwf",
        "read_sql",
        "read_sql_query",
        "read_html",
        "read_feather",
        "read_text",
        "read_bytes",
        "loadtxt",
        "genfromtxt",
        "connect",
        "PdfReader",
        "Document",
        "Presentation",
    }
)


_TRUSTED_LOADER_MODULES: dict[str, frozenset[str]] = {
    "conclave_helpers": frozenset({"load_table"}),
    "pandas": frozenset(
        {
            "read_csv",
            "read_excel",
            "read_parquet",
            "read_json",
            "read_table",
            "read_fwf",
            "read_sql",
            "read_sql_query",
            "read_html",
            "read_feather",
            "ExcelFile",
        }
    ),
    "polars": frozenset(
        {
            "read_csv",
            "read_excel",
            "read_parquet",
            "read_json",
            "read_ndjson",
            "scan_csv",
            "scan_parquet",
        }
    ),
    "pyarrow": frozenset({"read_table", "read_csv", "parquet", "csv"}),
    "pyarrow.parquet": frozenset({"read_table"}),
    "pyarrow.csv": frozenset({"read_csv"}),
    "numpy": frozenset({"load", "loadtxt", "genfromtxt"}),
    "openpyxl": frozenset({"load_workbook"}),
    "sqlite3": frozenset({"connect"}),
    "duckdb": frozenset({"connect", "read_csv", "read_parquet", "read_json"}),
    "psycopg": frozenset({"connect"}),
    "psycopg2": frozenset({"connect"}),
    "pypdf": frozenset({"PdfReader"}),
    "pypdf2": frozenset({"PdfReader"}),
    "pdfplumber": frozenset({"open"}),
    "fitz": frozenset({"open"}),
    "docx": frozenset({"Document"}),
    "pptx": frozenset({"Presentation"}),
    "tabula": frozenset({"read_pdf"}),
    "camelot": frozenset({"read_pdf"}),
}


_SANDBOX_STRINGIO = frozenset({"StringIO", "BytesIO"})
