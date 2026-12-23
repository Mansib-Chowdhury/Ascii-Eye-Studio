# ASCII Eye Studio sign-up

After the visitor enters their name and phone number and taps **Verify**, the page checks that the name is present and the phone format is valid, submits both to Web3Forms, and opens the converter if submission succeeds. Bangladesh numbers get the `+880` country code when it is missing. This is a simple access gate, not an account or SMS verification.

## Configure email delivery

1. The Web3Forms key is configured in `index.html`; its recipient is controlled by the Web3Forms account.
2. Restrict submissions to your deployed site's domain in Web3Forms. The key is public in browser code.
3. Deploy the site and test with a valid phone number. The page discloses that the number is emailed to the site owner.

The page does not keep a local phone-number record. Web3Forms processes the submission for email delivery.
