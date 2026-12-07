// System.Net.DnsResolver was added in .NET 11, the other target frameworks do not compile this example
#if NET11_0_OR_GREATER
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;

namespace BusinessMonitor.MailTools.Dns
{
    /// <summary>
    /// Example DNS resolver using the System.Net.DnsResolver that is built into .NET 11 and up,
    /// it needs no external DNS library
    /// </summary>
    /// <remarks>
    /// The built in resolver can resolve address (A and AAAA), MX, TXT, CNAME, NS, PTR and SRV records,
    /// which covers everything <see cref="IResolver"/> asks for. It has no generic query, record types
    /// such as CAA, SOA and DS can not be resolved with it.
    /// </remarks>
    [UnsupportedOSPlatform("wasi")]
    public class SystemNetDNSResolver : IResolver, IDisposable
    {
        // This namespace has a DnsResolver of its own, the built in one has to be fully qualified
        private readonly System.Net.DnsResolver _resolver;

        /// <summary>
        /// Initializes a new DNS resolver
        /// </summary>
        /// <param name="address">The IP address of the DNS server, null will use the DNS servers of the system</param>
        public SystemNetDNSResolver(IPAddress address = null)
        {
            var options = new DnsResolverOptions();

            if (address != null)
            {
                // Windows only accepts the default port, so we do not offer a custom one
                options.Servers.Add(new IPEndPoint(address, 53));
            }

            // Without servers in the options the DNS servers of the system are used
            _resolver = new System.Net.DnsResolver(options);
        }

        public string[] GetTextRecords(string domain)
        {
            return ToTextRecords(GetRecords(_resolver.ResolveTxt(domain), domain, "TXT"));
        }

        public IPAddress[] GetAddressRecords(string domain)
        {
            // Without an address family both the A and the AAAA records are resolved
            return ToAddressRecords(GetRecords(_resolver.ResolveAddresses(domain), domain, "A/AAAA"));
        }

        public string[] GetMailRecords(string domain)
        {
            return ToMailRecords(GetRecords(_resolver.ResolveMx(domain), domain, "MX"));
        }

        public async Task<string[]> GetTextRecordsAsync(string domain, CancellationToken cancellationToken = default)
        {
            var result = await _resolver.ResolveTxtAsync(domain, cancellationToken).ConfigureAwait(false);

            return ToTextRecords(GetRecords(result, domain, "TXT"));
        }

        public async Task<IPAddress[]> GetAddressRecordsAsync(string domain, CancellationToken cancellationToken = default)
        {
            var result = await _resolver.ResolveAddressesAsync(domain, cancellationToken).ConfigureAwait(false);

            return ToAddressRecords(GetRecords(result, domain, "A/AAAA"));
        }

        public async Task<string[]> GetMailRecordsAsync(string domain, CancellationToken cancellationToken = default)
        {
            var result = await _resolver.ResolveMxAsync(domain, cancellationToken).ConfigureAwait(false);

            return ToMailRecords(GetRecords(result, domain, "MX"));
        }

        public void Dispose()
        {
            _resolver.Dispose();
        }

        /// <summary>
        /// Returns the records of a result, an empty list when the name has no such records or does not exist.
        /// Any other response code is a failure and has to throw, see the remarks on <see cref="IResolver"/>
        /// </summary>
        private static IReadOnlyList<T> GetRecords<T>(DnsResult<T> result, string domain, string type)
        {
            switch (result.ResponseCode)
            {
                case DnsResponseCode.NoError:   // records, or NODATA when there are none of this type
                case DnsResponseCode.NxDomain:  // the name does not exist
                    return result.Records;

                default:
                    throw new InvalidOperationException($"The {type} lookup for '{domain}' failed with response code {result.ResponseCode}");
            }
        }

        private static string[] ToTextRecords(IReadOnlyList<TxtRecord> records)
        {
            // A TXT record can consist of multiple character-strings, these are joined without separator
            return records.Select(record => string.Concat(record.Values)).ToArray();
        }

        private static IPAddress[] ToAddressRecords(IReadOnlyList<AddressRecord> records)
        {
            return records.Select(record => record.Address).ToArray();
        }

        private static string[] ToMailRecords(IReadOnlyList<MxRecord> records)
        {
            // The exchange host name only, without the preference
            return records.Select(record => record.Exchange).ToArray();
        }
    }
}
#endif
