using System.Runtime.Versioning;
using System.Security.AccessControl;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    internal static int WindowsSetupEvidence()
    {
        // Only in-memory descriptors and records. No account lookup, profile or service.
        const string creator = "S-1-5-21-100-200-300-4000";
        const string app = @"C:\fixture\UDDL", parent = app + @"\ClientRequests";
        var target = new MutationDatabaseTarget(@"C:\fixture\db.DLDB", @"C:\fixture\db",
            Guid.NewGuid(), new string('a', 64), new string('b', 64), new string('c', 128));
        var digest = MutationCallBinding.TargetDigest(target);
        var root = Path.Combine(parent, digest);
        var host = new MutationDisposableHost(Guid.NewGuid(), "fixture-pipe", creator, @"C:\fixture");
        byte[] Marker(string principal) => StrictJson.Write(new {
            format = "UDDL-CLIENT-SETUP-PARENT", version = 1, principal, application_root = app, spool_parent = parent });
        var normal = StrictJson.Write(new {
            format = "UDDL-CLIENT-FIRST-SETUP", version = 1, principal = creator,
            target_digest = digest, spool_root = root });
        var disposable = StrictJson.Write(new {
            format = "UDDL-CLIENT-FIRST-SETUP", version = 2, principal = "S-1-5-18",
            target_digest = digest, spool_root = root, host_scope = host.Id,
            pipe_name = host.PipeName, service_principal = host.Principal, scope_root = host.Root });
        const string recovery = "CLIENT_SETUP_RECOVERY_REQUIRED", invalid = "CLIENT_CORRELATION_INVALID";

        Check("Windows inherited and protected DACLs pass the same descriptor check", () =>
        {
            foreach (var sddl in new[] { "D:(A;ID;FR;;;SY)", "D:P(A;;FR;;;SY)" })
            {
                var acl = new DirectorySecurity();
                acl.SetSecurityDescriptorSddlForm(sddl, AccessControlSections.Access);
                Assert(acl.AreAccessRulesProtected == sddl.StartsWith("D:P", StringComparison.Ordinal));
                MutationServiceStorage.ValidateSecurity(acl);
            }
        });
        Check("Windows historical parent marker keeps its original bytes and paths", () =>
        {
            var marker = Marker(creator);
            MutationClientSetup.ValidateParent(marker, app, parent);
            Assert(marker.SequenceEqual(Marker(creator)));
            Throws(recovery, () => MutationClientSetup.ValidateParent(marker, app + "X", parent));
            Throws(recovery, () => MutationClientSetup.ValidateParent(marker, app, parent + "X"));
            Throws(recovery, () => MutationClientSetup.ValidateParent(Marker("invalid"), app, parent));
            Throws(recovery, () => MutationClientSetup.ValidateParent(Marker("SY"), app, parent));
            Throws(recovery, () => MutationClientSetup.ValidateParent([], app, parent));
        });
        Check("Windows reservation binds exact target, spool and original route", () =>
        {
            MutationClientSetup.ValidateReservation(normal, target, root, null);
            MutationClientSetup.ValidateReservation(disposable, target, root, new(host));
            Throws(invalid, () => MutationClientSetup.ValidateReservation(normal, target, root + "X", null));
            Throws(invalid, () => MutationClientSetup.ValidateReservation(normal, target with { InstanceId = Guid.NewGuid() }, root, null));
            Throws(invalid, () => MutationClientSetup.ValidateReservation(normal, target, root, new(host)));
            Throws(invalid, () => MutationClientSetup.ValidateReservation(disposable, target, root, null));
            Throws(invalid, () => MutationClientSetup.ValidateReservation(disposable[..^1], target, root, new(host)));
            foreach (var changed in new[] { host with { Principal = "S-1-5-18" }, host with { PipeName = "other" },
                         host with { Id = Guid.NewGuid() }, host with { Root = host.Root + "X" } })
                Throws(invalid, () => MutationClientSetup.ValidateReservation(disposable, target, root, new(changed)));
        });
        return Finish();
    }
}
