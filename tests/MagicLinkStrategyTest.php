<?php

declare(strict_types=1);

namespace Componenta\Auth\MagicLink\Tests;

use Componenta\Auth\Context;
use Componenta\Auth\MagicLink\Denied\InvalidMagicLink;
use Componenta\Auth\MagicLink\MagicLinkPayload;
use Componenta\Auth\MagicLink\MagicLinkStrategy;
use Componenta\Auth\Session\PreAuthenticationTransaction;
use Componenta\Auth\Token\TokenCredential;
use Componenta\Auth\Token\TokenManagerInterface;
use Componenta\Auth\Token\TokenPurpose;
use Componenta\Auth\Token\TokenRecord;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MagicLinkStrategyTest extends TestCase
{
    public function testConsumesTokenOnlyWhenBindingMatchesCurrentPreAuth(): void
    {
        $identity = new MagicLinkIdentityFixture();
        $credential = TokenCredential::fromBytes(str_repeat('a', 32));
        $binding = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abd',
        );
        $record = new TokenRecord(
            $identity->uuid,
            new TokenPurpose('magic_link'),
            new DateTimeImmutable('2030-01-01T00:00:00+00:00'),
            new DateTimeImmutable('2030-01-01T00:05:00+00:00'),
            new DateTimeImmutable('2030-01-01T00:01:00+00:00'),
            binding: $binding->toString(),
        );
        $tokens = $this->createMock(TokenManagerInterface::class);
        $tokens->expects(self::once())
            ->method('consume')
            ->with(
                self::callback(
                    static fn(TokenCredential $value): bool =>
                        $value->toString() === $credential->toString(),
                ),
                self::callback(
                    static fn(TokenPurpose $purpose): bool =>
                        $purpose->value === 'magic_link',
                ),
                $binding->toString(),
            )
            ->willReturn($record);
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $preAuth = new PreAuthenticationTransaction(
            $binding,
            new DateTimeImmutable('2030-01-01T00:00:00+00:00'),
            new DateTimeImmutable('2030-01-01T00:05:00+00:00'),
        );

        $result = (new MagicLinkStrategy($tokens, $identities))->attempt(
            new MagicLinkPayload($credential, $binding),
            new Context([
                PreAuthenticationTransaction::class => $preAuth,
            ]),
        );

        self::assertSame($identity, $result->subject);
        self::assertSame(['magic_link'], $result->evidence?->methods);
        self::assertSame(
            ['one_time_link'],
            $result->evidence?->capabilities,
        );
    }

    /** @return iterable<string, array{string, ?string, ?string}> */
    public static function invalidConsumedRecords(): iterable
    {
        $binding = '018f6d5d-3f7a-7a9b-8c2f-123456789abd';
        yield 'wrong purpose' => ['password_reset', $binding, '2030-01-01T00:01:00Z'];
        yield 'wrong binding' => ['magic_link', '018f6d5d-3f7a-7a9b-8c2f-123456789abe', '2030-01-01T00:01:00Z'];
        yield 'unbound token' => ['magic_link', null, '2030-01-01T00:01:00Z'];
        yield 'unused record' => ['magic_link', $binding, null];
        yield 'used at expiry' => ['magic_link', $binding, '2030-01-01T00:05:00Z'];
        yield 'used after expiry' => ['magic_link', $binding, '2030-01-01T00:05:01Z'];
    }

    #[DataProvider('invalidConsumedRecords')]
    public function testInconsistentConsumedRecordCannotAuthenticate(
        string $purpose,
        ?string $recordBinding,
        ?string $usedAt,
    ): void {
        $binding = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $credential = TokenCredential::fromBytes(str_repeat('a', 32));
        $created = new DateTimeImmutable('2030-01-01T00:00:00Z');
        $expires = new DateTimeImmutable('2030-01-01T00:05:00Z');
        $record = new TokenRecord(
            (new MagicLinkIdentityFixture())->uuid,
            new TokenPurpose($purpose),
            $created,
            $expires,
            $usedAt === null ? null : new DateTimeImmutable($usedAt),
            binding: $recordBinding,
        );
        $tokens = $this->createMock(TokenManagerInterface::class);
        $tokens->expects(self::once())->method('consume')->with(
            $credential,
            self::callback(static fn(TokenPurpose $purpose): bool => $purpose->value === 'magic_link'),
            $binding->toString(),
        )->willReturn($record);
        $identities = $this->createMock(IdentityProviderInterface::class);
        $identities->expects(self::never())->method('findByUuid');

        $result = (new MagicLinkStrategy($tokens, $identities))->attempt(
            new MagicLinkPayload($credential, $binding),
            new Context([PreAuthenticationTransaction::class => new PreAuthenticationTransaction($binding, $created, $expires)]),
        );

        self::assertInstanceOf(InvalidMagicLink::class, $result->subject);
        self::assertNull($result->evidence);
    }

    public function testMismatchedBindingDoesNotConsumeToken(): void
    {
        $tokens = $this->createMock(TokenManagerInterface::class);
        $tokens->expects(self::never())->method('consume');
        $identities = $this->createMock(IdentityProviderInterface::class);
        $identities->expects(self::never())->method('findByUuid');
        $payloadBinding = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abd',
        );
        $currentBinding = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abe',
        );
        $preAuth = new PreAuthenticationTransaction(
            $currentBinding,
            new DateTimeImmutable('2030-01-01T00:00:00+00:00'),
            new DateTimeImmutable('2030-01-01T00:05:00+00:00'),
        );

        $result = (new MagicLinkStrategy($tokens, $identities))->attempt(
            new MagicLinkPayload(
                TokenCredential::fromBytes(str_repeat('a', 32)),
                $payloadBinding,
            ),
            new Context([
                PreAuthenticationTransaction::class => $preAuth,
            ]),
        );

        self::assertInstanceOf(InvalidMagicLink::class, $result->subject);
    }
}

final class MagicLinkIdentityFixture implements IdentityInterface
{
    public UuidInterface $uuid {
        get => Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
    }
}
