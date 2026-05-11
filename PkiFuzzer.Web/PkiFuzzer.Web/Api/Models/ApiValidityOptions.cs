namespace PkiFuzzer.Web.Api.Models
{
    public sealed class ApiValidityOptions
    {
        public DateTime? StartDate { get; set; }

        public DateTime? EndDate { get; set; }

        public int? Days { get; set; }

        public int? Months { get; set; }

        public int? Years { get; set; }
    }

}
