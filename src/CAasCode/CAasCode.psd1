@{
    RootModule = 'CAasCode.psm1'
    ModuleVersion = '1.0.0'
    GUID = '3cb674ef-dd52-4acf-8659-898ac0808550'
    Description = 'Manage Microsoft Entra Conditional Access policies as a JSON baseline.'
    PowerShellVersion = '7.2'
    CompatiblePSEditions = @('Core')
    FunctionsToExport = @(
        'Connect-CABaseline'
        'Export-CAPolicy'
        'Import-CABaseline'
        'Compare-CAPolicy'
        'Publish-CABaseline'
        'Test-CADrift'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
}
