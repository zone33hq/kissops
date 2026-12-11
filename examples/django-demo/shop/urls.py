from django.urls import path
from . import views

urlpatterns = [
    path("",                              views.home,           name="home"),
    path("healthz/",                      views.healthz,        name="healthz"),
    path("products/",                     views.product_list,   name="product_list"),
    path("products/<slug:slug>/",         views.product_detail, name="product_detail"),
    path("cart/",                         views.cart,           name="cart"),
    path("checkout/",                     views.checkout,       name="checkout"),
    path("search/",                       views.search,         name="search"),
    path("blog/",                         views.blog_index,     name="blog_index"),
    path("blog/<slug:slug>/",             views.blog_post,      name="blog_post"),
    path("account/",                      views.account,        name="account"),
    path("slow/",                         views.slow,           name="slow"),
    path("memory-leak/",                  views.memory_leak,    name="memory_leak"),
    path("flaky-db/",                     views.flaky_db,       name="flaky_db"),
    path("webhook/",                      views.webhook,        name="webhook"),
    path("api/orders/<uuid:order_id>/",   views.order_lookup,   name="order_lookup"),
]
