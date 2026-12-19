package notmain

import (
	"context"
	"flag"
	"os"

	"github.com/jmhodges/clock"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/bs3"
	"github.com/letsencrypt/boulder/cmd"
	"github.com/letsencrypt/boulder/config"
	bgrpc "github.com/letsencrypt/boulder/grpc"
	"github.com/letsencrypt/boulder/issuance"
	"github.com/letsencrypt/boulder/mtcb"
	mtcbpb "github.com/letsencrypt/boulder/mtcb/proto"
	"github.com/letsencrypt/boulder/sa"
	"github.com/letsencrypt/boulder/trees/treedb"
)

type Config struct {
	MTCB struct {
		cmd.ServiceConfig

		GRPCMTCB *cmd.GRPCServerConfig

		// DB, S3, and IssuerCerts are deprecated. Use the fields within the Issuers struct instead.
		DB          *cmd.DBConfig `validate:"required_with=IssuerCerts"`
		S3          *bs3.Config   `validate:"required_with=IssuerCerts"`
		IssuerCerts []string      `validate:"excluded_with=Issuers,required_without=Issuers,omitempty,len=1,dive,required"`

		Issuers []IssuerConfig `validate:"required_without=IssuerCerts,omitempty,min=1,dive"`
	}

	Syslog        blog.Config
	OpenTelemetry cmd.OpenTelemetryConfig
}

type IssuerConfig struct {
	DB       cmd.DBConfig `validate:"required"`
	S3       bs3.Config   `validate:"required"`
	CertFile string       `validate:"required"`

	// MaxValidityPeriod is the longest MaxValidityPeriod among the CertProfiles
	// of this issuer's MTCA. As in the MTCA, it sets how far apart the issuer's
	// landmarks are, per the CQRP, Section 2.6.2. The MTCB uses that to
	// estimate when a landmark-relative certificate will become available. If
	// it is not set, the MTCB does not serve landmark-relative certificates for
	// this issuer.
	MaxValidityPeriod config.Duration `validate:"-"`
}

func main() {
	grpcAddr := flag.String("addr", "", "gRPC listen address override")
	debugAddr := flag.String("debug-addr", "", "Debug server address override")
	configFile := flag.String("config", "", "File path to the configuration file for this service")

	flag.Parse()
	if *configFile == "" {
		flag.Usage()
		os.Exit(1)
	}

	var c Config
	err := cmd.ReadConfigFile(*configFile, &c)
	cmd.FailOnError(err, "Reading JSON config file into config structure")

	if *grpcAddr != "" {
		c.MTCB.GRPCMTCB.Address = *grpcAddr
	}
	if *debugAddr != "" {
		c.MTCB.DebugAddr = *debugAddr
	}

	scope, logger, oTelShutdown := cmd.StatsAndLogging(
		cmd.SyslogConfig{StdoutLevel: c.Syslog.StdoutLevel, SyslogLevel: c.Syslog.SyslogLevel},
		c.OpenTelemetry, c.MTCB.DebugAddr)
	defer oTelShutdown(context.Background())
	cmd.LogStartup(logger)

	slogger := cmd.NewSlogger(c.Syslog)

	tlsConfig, err := c.MTCB.TLS.Load(scope)
	cmd.FailOnError(err, "Loading TLS config")

	clk := clock.New()

	var mtcIssuers []mtcb.IssuerData
	if len(c.MTCB.Issuers) == 0 {
		if len(c.MTCB.IssuerCerts) != 1 {
			cmd.Fail("too many (or zero) issuers in 'IssuerCerts'; try 'Issuers' instead")
		}

		c.MTCB.Issuers = []IssuerConfig{{DB: *c.MTCB.DB, S3: *c.MTCB.S3, CertFile: c.MTCB.IssuerCerts[0]}}
	}

	for _, conf := range c.MTCB.Issuers {
		issuer, err := issuance.LoadCertificate(conf.CertFile)
		cmd.FailOnError(err, "Loading issuers")
		if !issuer.IsMTC() {
			cmd.Fail("issuer is not an MTC CA")
		}
		// Scope DB stats by issuer so they don't conflict
		issuerScope := prometheus.WrapRegistererWith(
			prometheus.Labels{"issuer": issuer.MTCAID().String()}, scope)
		dbMap, err := sa.InitDB(conf.DB, issuerScope, logger)
		cmd.FailOnError(err, "Opening DB")
		s3c, err := bs3.FromConfig(conf.S3, logger)
		cmd.FailOnError(err, "Loading S3 config")
		mtcIssuers = append(mtcIssuers, mtcb.IssuerData{
			Cert:        issuer,
			DBConn:      treedb.New(dbMap),
			TileStorage: s3c,
			MaxValidity: conf.MaxValidityPeriod.Duration,
		})
	}

	mtcbImpl, err := mtcb.New(mtcIssuers, slogger, clk)
	cmd.FailOnError(err, "Building MTCB")

	srv := bgrpc.NewServer(c.MTCB.GRPCMTCB, logger).Add(
		&mtcbpb.MTCB_ServiceDesc, mtcbImpl)

	start, err := srv.Build(tlsConfig, scope, clk)
	cmd.FailOnError(err, "Unable to setup MTCB gRPC server")

	cmd.FailOnError(start(), "MTCB gRPC service failed")
}

func init() {
	cmd.RegisterCommand("boulder-mtcb", main, &cmd.ConfigValidator{Config: &Config{}})
}
