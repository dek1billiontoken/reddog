const endpoint = "https://api.example.com/v1";

async function health() {
  const response = await fetch(`${endpoint}/health`);
  return response.ok;
}

module.exports = { health };
