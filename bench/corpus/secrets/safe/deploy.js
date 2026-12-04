const client = new Octokit({ auth: process.env.GITHUB_TOKEN });
module.exports = client;
