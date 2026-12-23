# ASCII Eye Studio sign-up

The page checks the phone number format and, after **Verify** is clicked, sends the number to the configured EmailJS template. It does not send an SMS or store the phone number.

## Configure email delivery

1. Create an EmailJS account and connect the email service you want to send from.
2. Create an email template. Set its recipient (`To Email`) to your inbox; use `{{phone_number}}` in the subject or message body. Keep the recipient fixed in the template.
3. In `index.html`, replace `YOUR_EMAILJS_PUBLIC_KEY` and `YOUR_EMAILJS_TEMPLATE_ID` with the values from EmailJS. The service ID has already been set.
4. In EmailJS security settings, restrict the allowed origin to the deployed site’s domain. Redeploy the site and test with a valid international-format phone number.

EmailJS credentials are used by the browser; its public key is intended to be visible. Do not put an email account password or private API key in this page.
