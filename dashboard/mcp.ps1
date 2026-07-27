#requires -Version 7.2
<#
.SYNOPSIS
    Servidor MCP local e somente leitura do WUFW via stdio.
.DESCRIPTION
    Expõe a camada compartilhada de contexto sem abrir porta TCP e sem
    disponibilizar operações de mutação do firewall.
#>

$script:WufwMcpProtocolVersions = @('2025-11-25','2025-06-18','2025-03-26')
$script:WufwMcpMaxMessageChars = 1048576

function New-WufwMcpResponse {
    param($Id, $Result)
    return [ordered]@{ jsonrpc='2.0'; id=$Id; result=$Result }
}

function New-WufwMcpError {
    param($Id, [int]$Code, [string]$Message, $Data = $null)
    $error = [ordered]@{ code=$Code; message=$Message }
    if ($null -ne $Data) { $error.data = $Data }
    return [ordered]@{ jsonrpc='2.0'; id=$Id; error=$error }
}

function ConvertTo-WufwMcpToolResult {
    param($Envelope)
    $json = ConvertTo-Json -InputObject $Envelope -Depth 20 -Compress
    $jsonBytes = [Text.Encoding]::UTF8.GetByteCount($json)
    if ($jsonBytes -gt $script:WufwMcpMaxMessageChars) {
        return [ordered]@{
            content = @([ordered]@{type='text';text='resultado excede 1 MiB; use filtros ou paginação'})
            structuredContent = [ordered]@{
                tool=$Envelope.tool;error='result_too_large';originalBytes=$jsonBytes
                instruction='use filtros, limit e offset'
            }
            isError = $true
        }
    }
    return [ordered]@{
        content = @([ordered]@{type='text';text=$json})
        structuredContent = $Envelope
        isError = $false
    }
}

function Invoke-WufwMcpRequest {
    param(
        $Request,
        [ValidateSet('summary','redacted','full-local')][string]$Privacy = 'redacted',
        $Shared = $null
    )
    $id = $Request.id
    $method = "$($Request.method)"
    $params = ConvertTo-WufwContextMap $Request.params

    switch ($method) {
        'initialize' {
            $requested = "$($params.protocolVersion)"
            $selected = if ($requested -in $script:WufwMcpProtocolVersions) { $requested } else { $script:WufwMcpProtocolVersions[0] }
            return New-WufwMcpResponse -Id $id -Result ([ordered]@{
                protocolVersion = $selected
                capabilities = [ordered]@{
                    tools = [ordered]@{listChanged=$false}
                    resources = [ordered]@{subscribe=$false;listChanged=$false}
                }
                serverInfo = [ordered]@{name='wufw';title='WUFW Firewall Context';version="$($script:WufwVersion)"}
                instructions = 'Servidor local somente leitura. Consulte status, regras, auditoria, exposição, tráfego, logs, histórico, postura, alertas e cobertura. Ausência de eventos deve ser interpretada junto dos pontos cegos.'
            })
        }
        'ping' {
            return New-WufwMcpResponse -Id $id -Result ([ordered]@{})
        }
        'tools/list' {
            $tools = @(Get-WufwContextToolDefinitions | ForEach-Object {
                [ordered]@{
                    name = $_.name
                    title = ($_.name -replace '_',' ')
                    description = $_.description
                    inputSchema = $_.inputSchema
                    annotations = [ordered]@{
                        readOnlyHint = $true
                        destructiveHint = $false
                        idempotentHint = $true
                        openWorldHint = $false
                    }
                }
            })
            return New-WufwMcpResponse -Id $id -Result ([ordered]@{tools=$tools})
        }
        'tools/call' {
            $name = "$($params.name)"
            if ([string]::IsNullOrWhiteSpace($name)) {
                return New-WufwMcpError -Id $id -Code -32602 -Message 'params.name é obrigatório.'
            }
            try {
                $arguments = ConvertTo-WufwContextMap $params.arguments
                $result = Invoke-WufwContextTool -Name $name -Arguments $arguments -Shared $Shared -MaximumPrivacy $Privacy
                return New-WufwMcpResponse -Id $id -Result (ConvertTo-WufwMcpToolResult $result)
            }
            catch {
                $safe = Protect-WufwContextString -Value "$($_.Exception.Message)" -Field 'error'
                if ($safe.Length -gt 400) { $safe = $safe.Substring(0, 400) }
                return New-WufwMcpResponse -Id $id -Result ([ordered]@{
                    content=@([ordered]@{type='text';text=$safe});isError=$true
                })
            }
        }
        'resources/list' {
            return New-WufwMcpResponse -Id $id -Result ([ordered]@{resources=@(Get-WufwContextResourceDefinitions)})
        }
        'resources/templates/list' {
            return New-WufwMcpResponse -Id $id -Result ([ordered]@{
                resourceTemplates=@(
                    [ordered]@{uriTemplate='wufw://history/{range}';name='Histórico por faixa';description='range: 24h, 7d ou 30d';mimeType='application/json'}
                    [ordered]@{uriTemplate='wufw://posture/{range}';name='Postura por faixa';description='range: 24h, 7d ou 30d';mimeType='application/json'}
                )
            })
        }
        'resources/read' {
            $uri = "$($params.uri)"
            if ([string]::IsNullOrWhiteSpace($uri)) {
                return New-WufwMcpError -Id $id -Code -32602 -Message 'params.uri é obrigatório.'
            }
            try {
                $resource = Read-WufwContextResource -Uri $uri -Shared $Shared -MaximumPrivacy $Privacy
                $text = ConvertTo-Json -InputObject $resource -Depth 20 -Compress
                return New-WufwMcpResponse -Id $id -Result ([ordered]@{
                    contents=@([ordered]@{uri=$uri;mimeType='application/json';text=$text})
                })
            }
            catch {
                return New-WufwMcpError -Id $id -Code -32602 -Message (Protect-WufwContextString -Value "$($_.Exception.Message)" -Field 'error')
            }
        }
        { $_ -in @('notifications/initialized','notifications/cancelled','notifications/progress') } {
            return $null
        }
        default {
            if ($null -eq $id) { return $null }
            return New-WufwMcpError -Id $id -Code -32601 -Message "método MCP não encontrado: '$method'."
        }
    }
}

function Start-WufwMcpServer {
    param([ValidateSet('summary','redacted','full-local')][string]$Privacy = 'redacted')

    # stdout pertence exclusivamente ao protocolo. Logs e mensagens humanas
    # nunca podem compartilhar este fluxo.
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $script:Opt.Quiet = $true

    while ($true) {
        $line = [Console]::In.ReadLine()
        if ($null -eq $line) { break }
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $response = $null
        try {
            if ([Text.Encoding]::UTF8.GetByteCount($line) -gt $script:WufwMcpMaxMessageChars) {
                $response = New-WufwMcpError -Id $null -Code -32600 -Message 'mensagem MCP excede 1 MiB.'
            }
            else {
                $request = $line | ConvertFrom-Json -Depth 30 -ErrorAction Stop
                if ($request -is [array] -or "$($request.jsonrpc)" -ne '2.0' -or [string]::IsNullOrWhiteSpace("$($request.method)")) {
                    $response = New-WufwMcpError -Id $request.id -Code -32600 -Message 'requisição JSON-RPC inválida.'
                }
                else {
                    $response = Invoke-WufwMcpRequest -Request $request -Privacy $Privacy
                }
            }
        }
        catch {
            $response = New-WufwMcpError -Id $null -Code -32700 -Message 'JSON MCP inválido.'
        }
        if ($null -ne $response) {
            $json = ConvertTo-Json -InputObject $response -Depth 30 -Compress
            if ([Text.Encoding]::UTF8.GetByteCount($json) -gt $script:WufwMcpMaxMessageChars) {
                $json = ConvertTo-Json -InputObject (
                    New-WufwMcpError -Id $response.id -Code -32603 -Message 'resposta MCP excede 1 MiB; use filtros ou paginação.'
                ) -Depth 8 -Compress
            }
            [Console]::Out.WriteLine($json)
            [Console]::Out.Flush()
        }
    }
}
