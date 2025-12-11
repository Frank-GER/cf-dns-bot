FROM nginx:alpine

COPY . /usr/share/nginx/html

# Configure nginx to serve SPA
COPY nginx.conf /etc/nginx/nginx.conf

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
