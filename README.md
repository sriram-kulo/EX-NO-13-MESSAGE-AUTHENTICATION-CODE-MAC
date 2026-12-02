# EX-NO-13-MESSAGE-AUTHENTICATION-CODE-MAC

## AIM:
To implement MESSAGE AUTHENTICATION CODE(MAC)

## ALGORITHM:

1. Message Authentication Code (MAC) is a cryptographic technique used to verify the integrity and authenticity of a message by using a secret key.

2. Initialization:
   - Choose a cryptographic hash function \( H \) (e.g., SHA-256) and a secret key \( K \).
   - The message \( M \) to be authenticated is input along with the secret key \( K \).

3. MAC Generation:
   - Compute the MAC by applying the hash function to the combination of the message \( M \) and the secret key \( K \): 
     \[
     \text{MAC}(M, K) = H(K || M)
     \]
     where \( || \) denotes concatenation of \( K \) and \( M \).

4. Verification:
   - The recipient, who knows the secret key \( K \), computes the MAC using the received message \( M \) and the same hash function.
   - The recipient compares the computed MAC with the received MAC. If they match, the message is authentic and unchanged.

5. Security: The security of the MAC relies on the secret key \( K \) and the strength of the hash function \( H \), ensuring that an attacker cannot forge a valid MAC without knowledge of the key.

## Program:
```
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define KEY_BUFFER_SIZE 1024
#define MESSAGE_BUFFER_SIZE 4096
#define SHA256_MAC_LENGTH 32

static int read_line(const char *prompt, char *buffer, size_t size)
{
	size_t length;
	int ch;

	printf("%s", prompt);
	fflush(stdout);
	if (!fgets(buffer, (int)size, stdin))
		return 0;

	length = strlen(buffer);
	if (length > 0 && buffer[length - 1] == '\n') {
		buffer[--length] = '\0';
		if (length > 0 && buffer[length - 1] == '\r')
			buffer[--length] = '\0';
		return 1;
	}
	if (feof(stdin))
		return 1;

	while ((ch = getchar()) != '\n' && ch != EOF)
		;
	return -1;
}

static int hex_value(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	value = (char)tolower((unsigned char)value);
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	return -1;
}

static int parse_mac(const char *text, unsigned char mac[SHA256_MAC_LENGTH])
{
	if (strlen(text) != SHA256_MAC_LENGTH * 2)
		return 0;
	for (size_t i = 0; i < SHA256_MAC_LENGTH; ++i) {
		int high = hex_value(text[i * 2]);
		int low = hex_value(text[i * 2 + 1]);
		if (high < 0 || low < 0)
			return 0;
		mac[i] = (unsigned char)((high << 4) | low);
	}
	return 1;
}

int main(void)
{
	char operation[16], key[KEY_BUFFER_SIZE];
	char message[MESSAGE_BUFFER_SIZE], received_mac[SHA256_MAC_LENGTH * 2 + 2];
	unsigned char computed_mac[EVP_MAX_MD_SIZE];
	unsigned char expected_mac[SHA256_MAC_LENGTH];
	unsigned int mac_length = 0;
	int input_status;

	input_status = read_line("Operation (generate/verify): ",
							 operation, sizeof operation);
	if (input_status != 1) {
		fprintf(stderr, "Could not read operation or input was too long.\n");
		return 1;
	}
	if (strcmp(operation, "generate") != 0 &&
		strcmp(operation, "verify") != 0) {
		fprintf(stderr, "Operation must be generate or verify.\n");
		return 1;
	}

	input_status = read_line("Secret key: ", key, sizeof key);
	if (input_status != 1 || key[0] == '\0') {
		fprintf(stderr, "Secret key must be non-empty and fit in the input buffer.\n");
		return 1;
	}
	input_status = read_line("Message: ", message, sizeof message);
	if (input_status != 1) {
		OPENSSL_cleanse(key, sizeof key);
		fprintf(stderr, "Could not read message or input was too long.\n");
		return 1;
	}

	if (strcmp(operation, "verify") == 0) {
		input_status = read_line("Received MAC (64 hexadecimal digits): ",
								 received_mac, sizeof received_mac);
		if (input_status != 1) {
			OPENSSL_cleanse(key, sizeof key);
			fprintf(stderr, "Could not read MAC or input was too long.\n");
			return 1;
		}
		if (!parse_mac(received_mac, expected_mac)) {
			OPENSSL_cleanse(key, sizeof key);
			fprintf(stderr, "MAC must contain exactly 64 hexadecimal digits.\n");
			return 1;
		}
	}

	if (!HMAC(EVP_sha256(), key, (int)strlen(key),
			  (const unsigned char *)message, strlen(message),
			  computed_mac, &mac_length) ||
		mac_length != SHA256_MAC_LENGTH) {
		OPENSSL_cleanse(key, sizeof key);
		fprintf(stderr, "HMAC-SHA-256 computation failed.\n");
		return 1;
	}

	if (strcmp(operation, "generate") == 0) {
		printf("Generated MAC (HMAC-SHA-256): ");
		for (unsigned int i = 0; i < mac_length; ++i)
			printf("%02x", (unsigned int)computed_mac[i]);
		putchar('\n');
	} else if (CRYPTO_memcmp(computed_mac, expected_mac,
							 SHA256_MAC_LENGTH) == 0) {
		puts("MAC verification successful: message is authentic and unchanged.");
	} else {
		OPENSSL_cleanse(key, sizeof key);
		fprintf(stderr, "MAC verification failed: message is not authentic or was modified.\n");
		return 1;
	}

	OPENSSL_cleanse(key, sizeof key);
	OPENSSL_cleanse(computed_mac, sizeof computed_mac);
	OPENSSL_cleanse(expected_mac, sizeof expected_mac);
	return 0;
}

```


## Output:
<img width="719" height="104" alt="image" src="https://github.com/user-attachments/assets/88580c8d-2571-41fa-9895-e4bc99504bb1" />



## Result:
The program is executed successfully.
