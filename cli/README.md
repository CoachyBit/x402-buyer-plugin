# x402-buyer

Looks at a seller before you pay it, or checks a saved receipt offline. It has no wallet and never pays.

After `pip install`, the command is on your PATH:

```sh
x402-buyer --verify https://seller.example/weather --max-usd 0.02
x402-buyer --receipt proof.txt --body answer.json --jwks jwks.json
```

In a clone of the repository it is `cli/x402-buyer`, with the same arguments. It comes with the Python package only: the npm
package has no command.

`--verify` asks for the price without paying, checks network, token, decimals, wallet, amount and deadline, reads the
seller's public keys, and asks the router whether the seller is safe to pay. That sends the seller's address, without its
query string, to the router. Choose another one with `--router`. One lookup counts as one of the router's free calls.

The result is one line of JSON. Exit codes: `0` good, `1` not good, `2` wrong arguments or an unreadable file,
`3` the seller did not answer.
