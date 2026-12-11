<?php

declare(strict_types=1);

namespace Componenta\Auth\MagicLink;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Auth\Session\Http\PreAuthenticationGrantPublisher;
use Componenta\Auth\Session\Http\PreAuthenticationRequestDispatcher;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Auth\Token\TokenPurpose;
use Componenta\Auth\Token\TokenRequest;
use Componenta\Auth\Token\TokenRequestQueueInterface;
use Componenta\Identity\Identifier;
use Componenta\Identity\UuidInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class MagicLinkRequestHandler implements RequestHandlerInterface
{
    private PreAuthenticationRequestDispatcher $dispatcher;

    public function __construct(
        private TokenRequestQueueInterface $queue,
        PreAuthenticationManagerInterface $preAuthentication,
        PreAuthenticationGrantPublisher $publisher,
        private ResponseFactoryInterface $responses,
        private string $identityField = 'identity',
        private int $preAuthenticationTtlSeconds = 600,
    ) {
        if (
            preg_match(
                '/\A[A-Za-z_][A-Za-z0-9_.-]*\z/D',
                $this->identityField,
            ) !== 1
        ) {
            throw new \InvalidArgumentException(
                'Magic-link identity field is invalid.',
            );
        }

        if (
            $this->preAuthenticationTtlSeconds < 30
            || $this->preAuthenticationTtlSeconds > 1800
        ) {
            throw new \InvalidArgumentException(
                'Magic-link pre-authentication TTL is invalid.',
            );
        }

        $this->dispatcher = new PreAuthenticationRequestDispatcher($preAuthentication, $publisher, $responses);
    }

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $body = $request->getParsedBody();
        $identity = is_array($body)
            ? ($body[$this->identityField] ?? null)
            : null;

        if (!is_string($identity) || !Identifier::isValid($identity)) {
            return $this->json(400, ['error' => 'invalid_identity']);
        }

        $response = $this->json(200, [
            'message' => 'If the account exists, a link has been sent.',
        ]);

        return $this->dispatcher->dispatch(
            $response,
            $this->preAuthenticationTtlSeconds,
            function (UuidInterface $transactionId) use ($identity): void {
                $this->queue->enqueue(new TokenRequest(
                    identity: $identity,
                    purpose: new TokenPurpose('magic_link'),
                    context: [
                        'binding' => $transactionId->toString(),
                    ],
                    binding: $transactionId->toString(),
                ));
            },
        );
    }

    /** @param array<string, mixed> $payload */
    private function json(int $status, array $payload): ResponseInterface
    {
        $response = $this->responses->createResponse($status);
        JsonResponseBody::write($response, $payload);

        return CredentialResponseHeaders::applyJson($response);
    }
}
