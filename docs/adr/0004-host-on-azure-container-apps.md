# Host on Azure Container Apps

The service is deployed to Azure as a container on Azure Container Apps. FastAPI runs unchanged in a container, scale-to-zero keeps an idle public demo near free, and the image stays portable off Azure.

## Considered Options

- **App Service (Python)**: no scale-to-zero, so an idle demo still costs money.
- **Azure Functions**: would mean restructuring the FastAPI app around Functions triggers.
