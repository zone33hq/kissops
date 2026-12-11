"""Static in-memory catalogue + blog so the demo has realistic data
without needing a database. Used by views.py.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Product:
    id: str
    slug: str
    name: str
    price_cents: int
    stock: int
    category: str
    description: str


PRODUCTS = [
    Product("p-001", "linen-shirt",     "Linen Shirt",          4900, 12, "apparel", "Light breathable summer shirt."),
    Product("p-002", "wool-jumper",     "Merino Wool Jumper",   8900,  4, "apparel", "Soft 100% merino wool."),
    Product("p-003", "leather-wallet",  "Leather Wallet",       3500, 22, "accessories", "Full-grain leather, hand stitched."),
    Product("p-004", "ceramic-mug",     "Ceramic Mug 350ml",    1500, 50, "home",    "Stoneware, dishwasher safe."),
    Product("p-005", "scented-candle",  "Scented Candle",       2200,  0, "home",    "Soy wax, 40h burn time."),
    Product("p-006", "field-notebook",  "Field Notebook A6",     900, 80, "stationery", "Dot-grid, 96 pages."),
    Product("p-007", "fountain-pen",    "Fountain Pen",         6500,  7, "stationery", "Medium nib, converter included."),
    Product("p-008", "espresso-beans",  "Espresso Beans 250g",  1800, 35, "grocery", "Single origin Brazil."),
    Product("p-009", "olive-oil",       "Olive Oil 500ml",      1200, 18, "grocery", "Cold-pressed Andalusian."),
    Product("p-010", "canvas-tote",     "Canvas Tote Bag",      1900, 30, "accessories", "Heavy 12oz cotton canvas."),
]

PRODUCTS_BY_SLUG = {p.slug: p for p in PRODUCTS}
PRODUCTS_BY_ID = {p.id: p for p in PRODUCTS}


@dataclass(frozen=True)
class Post:
    slug: str
    title: str
    author: str
    body: str


POSTS = [
    Post("how-we-source-linen", "How we source linen", "Maud",
         "We work with a single weaver in northern Portugal. Their flax is grown without irrigation..."),
    Post("notes-on-merino",     "Notes on merino wool", "Théo",
         "Not all merino is created equal. The micron count tells you most of what you need to know..."),
    Post("the-mug-story",       "The mug that took two years", "Aïcha",
         "We went through 14 prototypes before getting the handle right. Here is what we learned..."),
    Post("brewing-espresso",    "Brewing espresso at home", "Léa",
         "A short guide to dialling in shots: dose, yield, time. Skip everything else for the first month..."),
]

POSTS_BY_SLUG = {p.slug: p for p in POSTS}
