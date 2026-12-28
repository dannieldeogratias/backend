const app = require("./server/index");

const port = Number(process.env.PORT) || 3001;

app.listen(port, function() {
    console.log("Finance API is running on port " + port);
});