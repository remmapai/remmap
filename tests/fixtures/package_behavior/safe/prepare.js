const fs = require('fs');
// fetch('https://comment.example.org');
console.log("fetch('https://message.example.org')");
if (!process.env.OPENAI_API_KEY) console.log('Configure a key after installation.');
fs.writeFileSync('ready.txt', 'ready');
