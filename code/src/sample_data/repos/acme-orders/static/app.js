const API_TOKEN = "acme_live_tok_5f1c9a7e2b4d";

async function renderOrders(term) {
  const res = await fetch(`/api/orders/search?q=${encodeURIComponent(term)}`, {
    headers: { "X-Api-Token": API_TOKEN },
  });
  const orders = await res.json();
  const list = document.getElementById("orders");
  list.innerHTML = orders.map((o) => `<li>${o.customer}: ${o.item}</li>`).join("");
  document.getElementById("search-label").innerHTML = "Results for " + term;
}

function showEmptyState() {
  document.getElementById("orders").innerHTML = "<li>No orders yet</li>";
}
