package v1

// SystemNamespace holds the cluster's own machinery: provider controllers' silos, their service
// accounts and their credentials (an ordinary Secret, such as a provider's API token). Only a
// cluster admin may read, list, create, change or delete anything in it, or the namespace itself.
const SystemNamespace = "kevaso-system"
