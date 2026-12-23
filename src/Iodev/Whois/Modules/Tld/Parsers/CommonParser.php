<?php

declare(strict_types=1);

namespace Iodev\Whois\Modules\Tld\Parsers;

use Iodev\Whois\Exceptions\WhoisException;
use Iodev\Whois\Helpers\DomainHelper;
use Iodev\Whois\Helpers\GroupFilter;
use Iodev\Whois\Helpers\ParserHelper;
use Iodev\Whois\Modules\Tld\TldInfo;
use Iodev\Whois\Modules\Tld\TldResponse;
use Iodev\Whois\Modules\Tld\TldParser;

class CommonParser extends TldParser
{
    /** @var string */
    protected $headerKey = 'HEADER';

    /** @var bool */
    protected $isFlat = false;

    /** @var array */
    protected $domainKeys = [ "domain name" ];

    /** @var array */
    protected $whoisServerKeys = [ "whois server" ];

    /** @var array */
    protected $nameServersKeys = [ "name server" ];

    /** @var array */
    protected $nameServersKeysGroups = [ [ "ns 1", "ns 2", "ns 3", "ns 4" ] ];

    /** @var array */
    protected $dnssecKeys = [ "dnssec" ];

    /** @var array */
    protected $creationDateKeys = [ "creation date" ];

    /** @var array */
    protected $expirationDateKeys = [ "expiration date" ];

    /** @var array */
    protected $updatedDateKeys = [ "updated date" ];

    /** @var array */
    protected $ownerKeys = [ "owner-organization" ];

    /** @var array */
    protected $registrarKeys = [ "registrar" ];

    /** @var array */
    protected $statesKeys = [ "domain status" ];

    /** @var array */
    protected $notRegisteredStatesDict = [ "not registered" => 1 ];

    /** @var string */
    protected $emptyValuesDict = [
        "" => 1,
        "not.defined." => 1,
    ];

    /**
     * @return string
     */
    public function getType()
    {
        return $this->isFlat ? TldParser::COMMON_FLAT : TldParser::COMMON;
    }

    /**
     * @param array $cfg
     * @return $this
     */
    public function setConfig($cfg)
    {
        foreach ($cfg as $k => $v) {
            if (property_exists($this, $k)) {
                $this->{$k} = $v;
            }
        }
        return $this;
    }

    /**
     * @param TldResponse $response
     * @return TldInfo
     * @throws WhoisException
     */
    public function parseResponse(TldResponse $response)
    {
        $this->validateIsNotErrorResponse($response);

        $rootFilter = $this->filterFrom($response);
        $sel = $rootFilter->toSelector();
        $data = [
            "parserType" => $this->getType(),

            "domainName" => $sel->clean()
                ->selectKeys($this->domainKeys)
                ->mapDomain()
                ->removeEmpty()
                ->getFirst(''),

            "whoisServer" => $sel->clean()
                ->selectKeys($this->whoisServerKeys)
                ->mapAsciiServer()
                ->removeEmpty()
                ->getFirst(''),

            "nameServers" => $sel->clean()
                ->selectKeys($this->nameServersKeys)
                ->selectKeyGroups($this->nameServersKeysGroups)
                ->mapAsciiServer()
                ->removeEmpty()
                ->removeDuplicates(11)
                ->getAll(),

            "dnssec" => $sel->clean()
                ->selectKeys($this->dnssecKeys)
                ->removeEmpty()
                ->sort(SORT_ASC)
                ->getFirst(''),

            "creationDate" => $sel->clean()
                ->selectKeys($this->creationDateKeys)
                ->mapUnixTime($this->getOption('inversedDateMMDD', false))
                ->getFirst(''),

            "expirationDate" => $sel->clean()
                ->selectKeys($this->expirationDateKeys)
                ->mapUnixTime($this->getOption('inversedDateMMDD', false))
                ->getFirst(''),

            "updatedDate" => $sel->clean()
                ->selectKeys($this->updatedDateKeys)
                ->mapUnixTime($this->getOption('inversedDateMMDD', false))
                ->getFirst(''),

            "owner" => $sel->clean()
                ->selectKeys($this->ownerKeys)
                ->getFirst(''),

            "registrar" => $sel->clean()
                ->selectKeys($this->registrarKeys)
                ->getFirst(''),

            "states" => $sel->clean()
                ->selectKeys($this->statesKeys)
                ->mapStates()
                ->removeEmpty()
                ->removeDuplicates()
                ->getAll(),
        ];
        if ($data['domainName'] === '' && $this->getOption('domainNameFromQuery', false)) {
            $data['domainName'] = $this->domainNameFromQuery($response);
        }
        $info = $this->createDomainInfo($response, $data, [
            'groups' => $rootFilter->getGroups(),
            'rootFilter' => $rootFilter,
        ]);
        return $info->isValuable($this->notRegisteredStatesDict) ? $info : null;
    }

    /**
     * Some registries (e.g. BTCL) answer with an error that must not be read as a free domain.
     *
     * @param TldResponse $response
     * @throws WhoisException
     */
    protected function validateIsNotErrorResponse(TldResponse $response): void
    {
        foreach ($this->getOption('errorResponsePatterns', []) as $pattern) {
            if (preg_match($pattern, (string) $response->text)) {
                throw new WhoisException("WHOIS server '{$response->host}' answered with an error");
            }
        }
    }

    /**
     * Some registries (e.g. NIC Chile) omit the domain name from the response,
     * so the queried domain is used instead when the server opts in.
     *
     * @param TldResponse $response
     * @return string
     */
    protected function domainNameFromQuery(TldResponse $response): string
    {
        return DomainHelper::filterAscii(DomainHelper::toAscii(mb_strtolower((string) $response->domain)));
    }

    /**
     * @param TldResponse $response
     * @param array $data
     * @param array $options
     * @return TldInfo
     */
    protected function createDomainInfo(TldResponse $response, array $data, $options = [])
    {
        return new TldInfo($response, $data, $options);
    }

    /**
     * @return GroupFilter
     */
    protected function createGroupFilter(): GroupFilter
    {
        return new GroupFilter();
    }

    /**
     * @param TldResponse $response
     * @return GroupFilter
     */
    protected function filterFrom(TldResponse $response)
    {
        $groups = $this->groupsFromText($response->text);
        $filter = $this->createGroupFilter()
            ->setGroups($groups)
            ->useIgnoreCase(true)
            ->useMatchFirstOnly(true)
            ->handleEmpty($this->emptyValuesDict);

        if ($this->isFlat) {
            return $filter->mergeGroups();
        }
        return $filter->filterIsDomain($response->domain, $this->domainKeys)
            ->useFirstGroup();
    }

    /**
     * @param string $text
     * @return array
     */
    protected function groupsFromText($text)
    {
        $lines = $this->removeIgnoredLines(ParserHelper::splitLines($text));
        $lines = $this->expandValueListHeaders($lines, $this->getOption('valueListHeaders', []));
        return ParserHelper::linesToGroups($lines, $this->headerKey);
    }

    /**
     * @param string[] $lines
     * @return string[]
     */
    protected function removeIgnoredLines(array $lines): array
    {
        $patterns = $this->getOption('ignoredLinePatterns', []);
        if (empty($patterns)) {
            return $lines;
        }
        return array_values(array_filter($lines, function ($line) use ($patterns) {
            foreach ($patterns as $pattern) {
                if (preg_match($pattern, $line)) {
                    return false;
                }
            }
            return true;
        }));
    }

    /**
     * @param string[] $lines
     * @param array $valueListHeaders header => key to give each value
     * @return string[]
     */
    protected function expandValueListHeaders(array $lines, array $valueListHeaders): array
    {
        if (empty($valueListHeaders)) {
            return $lines;
        }
        $headerKeys = array_change_key_case($valueListHeaders, CASE_LOWER);
        $result = [];
        $key = null;
        $hasValues = false;
        foreach ($lines as $line) {
            $trimmed = trim($line);
            $header = mb_strtolower(rtrim($trimmed, ': '));
            if (substr($trimmed, -1) === ':' && isset($headerKeys[$header])) {
                $key = $headerKeys[$header];
                $hasValues = false;
                continue;
            }
            if ($key === null) {
                $result[] = $line;
                continue;
            }
            if ($trimmed === '') {
                if ($hasValues) {
                    $key = null;
                }
                $result[] = $line;
                continue;
            }
            if (strpos($trimmed, ':') !== false) {
                $key = null;
                $result[] = $line;
                continue;
            }
            $result[] = $key . ': ' . $trimmed;
            $hasValues = true;
        }
        return $result;
    }
}
