<?php

declare(strict_types=1);

namespace Componenta\Auth\MagicLink\Tests;

use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\MagicLink\MagicLinkExtractor;
use Componenta\Auth\MagicLink\MagicLinkPayload;
use Componenta\Auth\Token\TokenCredential;
use Componenta\Identity\Uuid;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MagicLinkExtractorTest extends TestCase
{
    public function testExtractsOpaqueCredentialAndBrowserBindingOnlyFromPostBody(): void
    {
        $credential = TokenCredential::fromBytes(str_repeat('a', 32));
        $binding = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $extractor = new MagicLinkExtractor();
        $payload = $extractor->extract(
            (new ServerRequest('POST', '/verify'))
                ->withParsedBody([
                    'token' => $credential->toString(),
                    'binding' => $binding->toString(),
                ]),
        );

        self::assertInstanceOf(MagicLinkPayload::class, $payload);
        self::assertSame(
            $credential->toString(),
            $payload->credential->toString(),
        );
        self::assertTrue($payload->bindingId->equals($binding));
        self::assertNull($extractor->extract(
            (new ServerRequest('GET', '/verify'))
                ->withQueryParams([
                    'token' => $credential->toString(),
                    'binding' => $binding->toString(),
                ]),
        ));
    }

    /** @return iterable<string, array{array<string, mixed>|object, string, string}> */
    public static function invalidLinkSubmissions(): iterable
    {
        $token = TokenCredential::fromBytes(str_repeat('a', 32))->toString();
        $binding = '018f6d5d-3f7a-7a9b-8c2f-123456789abc';

        yield 'non-array form' => [(object) ['proof' => $token], 'body', 'Invalid field'];
        yield 'binding absent' => [['proof' => $token], 'browser', 'Missing required field'];
        yield 'non-string credential' => [['proof' => 123, 'browser' => $binding], 'proof', 'Invalid field'];
        yield 'malformed credential' => [['proof' => 'bad', 'browser' => $binding], 'proof', 'Invalid field'];
        yield 'non-string binding' => [['proof' => $token, 'browser' => 123], 'browser', 'Invalid field'];
        yield 'malformed binding' => [['proof' => $token, 'browser' => 'bad'], 'browser', 'Invalid field'];
    }

    /** @param array<string, mixed>|object $form */
    #[DataProvider('invalidLinkSubmissions')]
    public function testIncompleteOrMalformedPostReportsTheConfiguredField(
        array|object $form,
        string $field,
        string $reason,
    ): void {
        $extractor = new MagicLinkExtractor(tokenField: 'proof', bindingField: 'browser');

        try {
            $extractor->extract((new ServerRequest('POST', '/verify'))->withParsedBody($form));
            self::fail('An invalid submission was accepted.');
        } catch (InvalidPayloadException $failure) {
            self::assertSame($field, $failure->field);
            self::assertSame($reason . ': ' . $field, $failure->getMessage());
        }
    }

    public function testEmptyFormDoesNotConflictWithOtherCredentialExtractors(): void
    {
        $request = new ServerRequest('POST', '/verify');
        $extractor = new MagicLinkExtractor();

        self::assertNull($extractor->extract($request));
        self::assertNull($extractor->extract($request->withParsedBody(['binding' => 'unused'])));
    }
}
