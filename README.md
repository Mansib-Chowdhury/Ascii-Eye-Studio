# ASCII Eye Studio sign-up

The page checks the phone number format and, after **Verify** is clicked, submits the number to Web3Forms for email delivery. It does not send an SMS or store the phone number.

## Configure email delivery

1. Create a Web3Forms access key using the inbox where you want to receive submissions, and complete any email verification requested by the service.
2. The current Web3Forms key is configured in `index.html`. Because it is already public, restrict it to your deployed site's domain in Web3Forms.
3. In Web3Forms, restrict submissions to your deployed site's domain. The page sends only the `phone_number` field.
4. Deploy the site and test with a valid international-format phone number.

The access key is used by a browser form, so it is visible in the page source. Domain restrictions help prevent other sites from abusing it.
