using Bdev.Net.Dns;
using Bdev.Net.Dns.Records;
using System.Linq;
using System.Net;

namespace BusinessMonitor.MailTools.Dns
{
    /// <summary>
    /// DNS resolver using Bdev.Net.Dns
    /// </summary>
    public class DnsResolver : IResolver
    {
        private readonly IPAddress _address;

        /// <summary>
        /// Initializes a new DNS resolver
        /// </summary>
        /// <param name="address">The IP address of the DNS server, null will use the default</param>
        public DnsResolver(IPAddress address = null)
        {
            _address = address;
        }

        public string[] GetTextRecords(string domain)
        {
            var response = Resolver.Lookup(domain, DnsType.TXT, _address);
            var records = response.Answers
                .Where(record => record.Type == DnsType.TXT)
                .Select(record => (record.Record as TXTRecord).Value);

            return records.ToArray();
        }

        public IPAddress[] GetAddressRecords(string domain)
        {
            // Both A and AAAA, with A records only an IPv6-only host appears to have no addresses
            var response = Resolver.Lookup(domain, DnsType.A, _address);
            var records = response.Answers
                .Where(record => record.Type == DnsType.A)
                .Select(record => (record.Record as ANameRecord).IPAddress);

            var response6 = Resolver.Lookup(domain, DnsType.AAAA, _address);
            var records6 = response6.Answers
                .Where(record => record.Type == DnsType.AAAA)
                .Select(record => (record.Record as AAAARecord).IPAddress);

            return records.Concat(records6).ToArray();
        }

        public string[] GetMailRecords(string domain)
        {
            var response = Resolver.Lookup(domain, DnsType.MX, _address);
            var records = response.Answers
                .Where(record => record.Type == DnsType.MX)
                .Select(record => (record.Record as MXRecord).DomainName);

            return records.ToArray();
        }
    }
}
